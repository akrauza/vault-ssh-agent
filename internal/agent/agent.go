// Package agent implements the SSH agent: one in-memory key per profile,
// each offered with a short-lived certificate signed by Vault, plus
// pass-through of an upstream agent's keys. Sockets can require the person
// to approve (or choose) the certificate on every connection.
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

// CommentPrefix starts the comment of every identity this agent manages.
const CommentPrefix = "vault-ssh-agent:"

// StatusExtension is an agent protocol extension that reports cached
// profile state without refreshing certificates or logging in.
const StatusExtension = "status@vault-ssh-agent"

// ProfileStatus is one entry in the StatusExtension response.
type ProfileStatus struct {
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	Principals  []string  `json:"principals"`
	Serial      uint64    `json:"serial,omitempty"`
	ValidBefore time.Time `json:"valid_before,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
}

// retryAfter stops a failing profile from hitting Vault on every request.
const retryAfter = 30 * time.Second

// Signer obtains certificates; *vault.Client implements it.
type Signer interface {
	SignKey(ctx context.Context, req vault.SignRequest) (vault.Signed, error)
}

// Agent holds the profiles and serves the agent protocol.
type Agent struct {
	profiles      []*profile
	signer        Signer
	refreshBefore time.Duration
	upstream      string
	log           *slog.Logger
	now           func() time.Time

	approver   Approver
	knownHosts []string
	promptMu   sync.Mutex   // one approval dialog at a time
	audit      slog.Handler // nil records nothing
	console    func(string) // nil: no system log copy

	eventsMu sync.Mutex
	events   []Event

	lockMu     sync.Mutex
	passphrase []byte // non-nil while locked
}

type profile struct {
	cfg    *config.Profile
	signer ssh.Signer // the profile's private key
	pub    ssh.PublicKey

	mu        sync.Mutex
	cert      *ssh.Certificate
	lastErr   error
	lastErrAt time.Time
}

// New generates one key per profile. upstream is an ssh-agent socket path,
// or "" for none.
func New(profiles []*config.Profile, s Signer, refreshBefore time.Duration, upstream string, log *slog.Logger) (*Agent, error) {
	a := &Agent{signer: s, refreshBefore: refreshBefore, upstream: upstream, log: log, now: time.Now}
	for _, pc := range profiles {
		key, err := generateKey(pc.KeyType)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", pc.Name, err)
		}
		sg, err := ssh.NewSignerFromKey(key)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", pc.Name, err)
		}
		a.profiles = append(a.profiles, &profile{cfg: pc, signer: sg, pub: sg.PublicKey()})
	}
	return a, nil
}

func generateKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 3072)
	}
	return nil, fmt.Errorf("unsupported key type %q", keyType)
}

// Serve accepts agent connections until ctx is cancelled, offering what
// sc selects.
func (a *Agent) Serve(ctx context.Context, ln net.Listener, sc Scope) error {
	profiles := a.profiles
	if sc.Profiles != nil {
		profiles = nil
		for _, name := range sc.Profiles {
			var found *profile
			for _, p := range a.profiles {
				if p.cfg.Name == name {
					found = p
				}
			}
			if found == nil {
				return fmt.Errorf("unknown profile %q", name)
			}
			profiles = append(profiles, found)
		}
	}
	upstream := ""
	if sc.Upstream {
		upstream = a.upstream
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	slots := make(chan struct{}, maxConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			a.log.Warn("too many agent connections; refusing one", "limit", maxConns)
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			a.serveConn(ctx, conn, profiles, upstream, sc)
		}()
	}
}

func (a *Agent) serveConn(ctx context.Context, conn net.Conn, profiles []*profile, upstream string, sc Scope) {
	defer conn.Close()
	s := &session{a: a, ctx: ctx, profiles: profiles, upPath: upstream, mode: sc.Prompt, forwarded: sc.Forwarded,
		id: newSessionID(), socket: filepath.Base(conn.LocalAddr().String())}
	s.pid, s.process = peerProcess(conn)
	defer s.close()
	// Only the dialog is tied to the client; signing keeps ctx, so that one
	// client leaving isn't remembered as a Vault failure.
	client, gone := context.WithCancel(ctx)
	defer gone()
	s.client = client
	in := requests(conn, gone)
	defer in.Close()
	rw := struct {
		io.Reader
		io.Writer
	}{in, conn}
	if err := agent.ServeAgent(s, rw); err != nil && !errors.Is(err, io.EOF) {
		a.log.Debug("agent connection ended", "err", err)
	}
}

// certificates returns a current certificate for every profile that has
// one, refreshing those due in parallel. Failing profiles are logged and
// skipped so ssh can fall through to other identities.
func (a *Agent) certificates(ctx context.Context, profiles []*profile, s *session) []*profileCert {
	out := make([]*profileCert, len(profiles))
	var wg sync.WaitGroup
	for i, p := range profiles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cert, err := a.current(ctx, p, s)
			if err != nil {
				s.logger().Warn("no certificate for profile", "profile", p.cfg.Name, "err", err)
				return
			}
			out[i] = &profileCert{p: p, cert: cert}
		}()
	}
	wg.Wait()
	certs := out[:0]
	for _, pc := range out {
		if pc != nil {
			certs = append(certs, pc)
		}
	}
	return certs
}

type profileCert struct {
	p    *profile
	cert *ssh.Certificate
}

// current returns p's certificate, re-signing it when it is within
// refreshBefore of expiry (capped at a third of its lifetime). A new one is
// recorded and logged against s, the connection that asked for it.
func (a *Agent) current(ctx context.Context, p *profile, s *session) (*ssh.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := a.now()

	if p.cert != nil && now.Before(refreshAt(p.cert, a.refreshBefore)) {
		return p.cert, nil
	}
	stillValid := p.cert != nil && now.Before(validBefore(p.cert))
	if p.lastErr != nil && now.Sub(p.lastErrAt) < retryAfter {
		if stillValid {
			return p.cert, nil
		}
		return nil, p.lastErr
	}

	cert, signed, err := a.sign(ctx, p)
	if err != nil {
		p.lastErr, p.lastErrAt = err, now
		if stillValid {
			s.logger().Warn("certificate refresh failed; using current certificate until it expires",
				"profile", p.cfg.Name, "expires", validBefore(p.cert), "err", err)
			return p.cert, nil
		}
		return nil, err
	}
	p.cert, p.lastErr = cert, nil
	// A signature with it is recorded too, and refused if that fails.
	_ = s.record("certificate_issued", certificateAttrs(p.cfg.Name, cert, signed)...)
	s.logger().Info("signed certificate", "profile", p.cfg.Name, "serial", cert.Serial,
		"principals", cert.ValidPrincipals, "expires", validBefore(cert).Format(time.RFC3339))
	return cert, nil
}

func (a *Agent) sign(ctx context.Context, p *profile) (*ssh.Certificate, vault.Signed, error) {
	signed, err := a.signer.SignKey(ctx, vault.SignRequest{
		Mount:      p.cfg.Mount,
		Role:       p.cfg.Role,
		PublicKey:  string(ssh.MarshalAuthorizedKey(p.pub)),
		Principals: p.cfg.Principals,
		TTL:        time.Duration(p.cfg.TTL),
		Extensions: p.cfg.Extensions,
	})
	if err != nil {
		return nil, vault.Signed{}, err
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signed.Certificate))
	if err != nil {
		return nil, vault.Signed{}, fmt.Errorf("parsing signed certificate: %w", err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, vault.Signed{}, errors.New("Vault returned a public key, not a certificate")
	}
	if !bytes.Equal(cert.Key.Marshal(), p.pub.Marshal()) {
		return nil, vault.Signed{}, errors.New("Vault signed a different public key than requested")
	}
	if cert.CertType != ssh.UserCert {
		return nil, vault.Signed{}, errors.New("Vault returned a host certificate")
	}
	if err := checkGrant(cert, p.cfg.Principals, time.Duration(p.cfg.TTL), a.now()); err != nil {
		return nil, vault.Signed{}, fmt.Errorf("refusing certificate from Vault: %w", err)
	}
	return cert, signed, nil
}

func validBefore(c *ssh.Certificate) time.Time {
	if c.ValidBefore == ssh.CertTimeInfinity || c.ValidBefore > 1<<62 {
		return time.Unix(1<<62, 0)
	}
	return time.Unix(int64(c.ValidBefore), 0)
}

func refreshAt(c *ssh.Certificate, before time.Duration) time.Time {
	end := validBefore(c)
	if c.ValidAfter != 0 && c.ValidBefore != ssh.CertTimeInfinity {
		if third := end.Sub(time.Unix(int64(c.ValidAfter), 0)) / 3; third < before {
			before = third
		}
	}
	return end.Add(-before)
}

// Status reports each profile's cached certificate state without signing.
func (a *Agent) Status() []ProfileStatus { return a.status() }

func (a *Agent) status() []ProfileStatus {
	out := make([]ProfileStatus, 0, len(a.profiles))
	for _, p := range a.profiles {
		p.mu.Lock()
		st := ProfileStatus{Name: p.cfg.Name, Role: p.cfg.Mount + "/sign/" + p.cfg.Role, Principals: p.cfg.Principals}
		if p.cert != nil {
			st.Serial, st.ValidBefore = p.cert.Serial, validBefore(p.cert)
		}
		if p.lastErr != nil {
			st.LastError = p.lastErr.Error()
		}
		p.mu.Unlock()
		out = append(out, st)
	}
	return out
}

func (a *Agent) locked() bool {
	a.lockMu.Lock()
	defer a.lockMu.Unlock()
	return a.passphrase != nil
}

// findProfile matches a key sent by a client against the session's
// certificates or their underlying keys.
func (s *session) findProfile(key ssh.PublicKey) *profile {
	// ServeAgent passes an *agent.Key wrapping the raw blob; parse it so a
	// certificate can be matched by its underlying key.
	if parsed, err := ssh.ParsePublicKey(key.Marshal()); err == nil {
		key = parsed
	}
	if c, ok := key.(*ssh.Certificate); ok {
		key = c.Key
	}
	blob := key.Marshal()
	for _, p := range s.profiles {
		if bytes.Equal(blob, p.pub.Marshal()) {
			return p
		}
	}
	return nil
}

// session serves one client connection and owns its upstream connection,
// so per-connection state such as session-bind reaches the upstream agent.
type session struct {
	// id, socket and the peer process appear in every record about it.
	id, socket, process string
	pid                 int
	// client ends when the peer disconnects.
	client   context.Context
	a        *Agent
	ctx      context.Context
	profiles []*profile
	upPath   string // "" when this socket has no pass-through
	mode     PromptMode

	mu sync.Mutex
	// forwarded is set when another host may be on the other end: the
	// socket is meant for forwarding, or ssh sent a forwarding (or
	// unverifiable) session-bind. It is never cleared.
	forwarded bool
	upConn    net.Conn
	up        agent.ExtendedAgent
	upFailed  bool

	binds   []*hostBind
	decided bool       // the person has been asked (or needn't be)
	allowed []*profile // profiles approved for this connection
	// shown is the accounts the person saw for each profile, and sessionID
	// the SSH session the approval was used for.
	shown     map[*profile][]string
	sessionID []byte
}

var errNoUpstream = errors.New("vault-ssh-agent: no upstream agent")

var errForwarded = errors.New("vault-ssh-agent: not allowed over a forwarded connection")

func (s *session) isForwarded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forwarded
}

func (s *session) setForwarded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forwarded = true
}

func (s *session) upstream() (agent.ExtendedAgent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The person's other keys are never offered to another host.
	if s.forwarded {
		return nil, errNoUpstream
	}
	if s.up != nil {
		return s.up, nil
	}
	if s.upPath == "" || s.upFailed {
		return nil, errNoUpstream
	}
	conn, err := net.Dial("unix", s.upPath)
	if err != nil {
		s.upFailed = true
		s.a.log.Debug("upstream agent unavailable", "socket", s.upPath, "err", err)
		return nil, errNoUpstream
	}
	s.upConn, s.up = conn, agent.NewClient(conn)
	return s.up, nil
}

func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upConn != nil {
		s.upConn.Close()
	}
}

func (s *session) List() ([]*agent.Key, error) {
	if s.a.locked() {
		return nil, nil
	}
	var keys []*agent.Key
	for _, pc := range s.a.certificates(s.ctx, s.approved(), s) {
		keys = append(keys, &agent.Key{
			Format: pc.cert.Type(),
			Blob:   pc.cert.Marshal(),
			Comment: fmt.Sprintf("%s%s principals=%s expires=%s", CommentPrefix, pc.p.cfg.Name,
				strings.Join(pc.cert.ValidPrincipals, ","), validBefore(pc.cert).Format(time.RFC3339)),
		})
	}
	if up, err := s.upstream(); err == nil {
		upKeys, err := up.List()
		if err != nil {
			s.a.log.Warn("listing upstream agent keys", "err", err)
		}
		keys = append(keys, upKeys...)
	}
	return keys, nil
}

func (s *session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

func (s *session) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if s.a.locked() {
		return nil, errors.New("agent is locked")
	}
	fingerprint := ""
	if k, err := ssh.ParsePublicKey(key.Marshal()); err == nil {
		fingerprint = ssh.FingerprintSHA256(k)
	}
	if p := s.findProfile(key); p != nil {
		var req *userauthRequest
		// Only certificates approved on this connection may be used, so a
		// forwarded agent can't sign with a profile the person refused.
		err := errors.New("certificate not approved for this connection")
		if s.isApproved(p) {
			req, err = s.authorize(p, data)
		}
		attrs := append(append(s.destination(), slog.String("profile", p.cfg.Name)), loginAttrs(req)...)
		if err != nil {
			s.logger().Warn("refused to sign", "profile", p.cfg.Name, "err", err)
			s.record("sign_refused", append(attrs, slog.String("reason", err.Error()))...)
			return nil, fmt.Errorf("vault-ssh-agent: %w", err)
		}
		if err := s.record("signature", attrs...); err != nil {
			return nil, err
		}
		return signWithFlags(p.signer, data, flags)
	}
	up, err := s.upstream()
	if err != nil {
		s.record("sign_refused", append(s.destination(), slog.String("key", fingerprint), slog.String("reason", "key not available on this connection"))...)
		return nil, errors.New("key not found")
	}
	// The person's own keys sign anything; note the login if it is one.
	attrs := append(s.destination(), slog.String("key", fingerprint))
	if req, err := parseUserauth(data); err == nil {
		attrs = append(s.destination(), loginAttrs(req)...)
	}
	if err := s.record("upstream_signature", attrs...); err != nil {
		return nil, err
	}
	return up.SignWithFlags(key, data, flags)
}

func signWithFlags(sg ssh.Signer, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if sg.PublicKey().Type() != ssh.KeyAlgoRSA || flags == 0 {
		return sg.Sign(rand.Reader, data)
	}
	as, ok := sg.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("key does not support RSA SHA-2 signatures")
	}
	alg := ssh.KeyAlgoRSASHA256
	if flags&agent.SignatureFlagRsaSha512 != 0 {
		alg = ssh.KeyAlgoRSASHA512
	}
	return as.SignWithAlgorithm(rand.Reader, data, alg)
}

// manage records a request to change the agent or its keys.
func (s *session) manage(op string, do func() error) error {
	err := do()
	result := "ok"
	if err != nil {
		result = err.Error()
	}
	s.record("manage", slog.String("operation", op), slog.String("result", result), slog.Bool("forwarded", s.isForwarded()))
	return err
}

func (s *session) Add(key agent.AddedKey) error {
	return s.manage("add", func() error { return s.add(key) })
}

func (s *session) add(key agent.AddedKey) error {
	if s.isForwarded() {
		return errForwarded
	}
	up, err := s.upstream()
	if err != nil {
		return err
	}
	return up.Add(key)
}

func (s *session) Remove(key ssh.PublicKey) error {
	return s.manage("remove", func() error { return s.remove(key) })
}

func (s *session) remove(key ssh.PublicKey) error {
	if s.isForwarded() {
		return errForwarded
	}
	if s.findProfile(key) != nil {
		return errors.New("vault-ssh-agent: profile keys cannot be removed")
	}
	up, err := s.upstream()
	if err != nil {
		return err
	}
	return up.Remove(key)
}

func (s *session) RemoveAll() error {
	return s.manage("remove_all", func() error { return s.removeAll() })
}

// removeAll clears the upstream agent; profile keys are not removable.
func (s *session) removeAll() error {
	if s.isForwarded() {
		return errForwarded
	}
	up, err := s.upstream()
	if err != nil {
		return nil
	}
	return up.RemoveAll()
}

func (s *session) Lock(passphrase []byte) error {
	return s.manage("lock", func() error { return s.lock(passphrase) })
}

func (s *session) lock(passphrase []byte) error {
	if s.isForwarded() {
		return errForwarded
	}
	s.a.lockMu.Lock()
	if s.a.passphrase != nil {
		s.a.lockMu.Unlock()
		return errors.New("agent is already locked")
	}
	s.a.passphrase = append([]byte{}, passphrase...)
	s.a.lockMu.Unlock()
	if up, err := s.upstream(); err == nil {
		if err := up.Lock(passphrase); err != nil {
			s.a.log.Warn("locking upstream agent", "err", err)
		}
	}
	return nil
}

func (s *session) Unlock(passphrase []byte) error {
	return s.manage("unlock", func() error { return s.unlock(passphrase) })
}

func (s *session) unlock(passphrase []byte) error {
	if s.isForwarded() {
		return errForwarded
	}
	s.a.lockMu.Lock()
	if s.a.passphrase == nil || subtle.ConstantTimeCompare(s.a.passphrase, passphrase) != 1 {
		s.a.lockMu.Unlock()
		return errors.New("incorrect passphrase")
	}
	s.a.passphrase = nil
	s.a.lockMu.Unlock()
	if up, err := s.upstream(); err == nil {
		if err := up.Unlock(passphrase); err != nil {
			s.a.log.Warn("unlocking upstream agent", "err", err)
		}
	}
	return nil
}

func (s *session) Signers() ([]ssh.Signer, error) {
	return nil, errors.New("vault-ssh-agent: Signers is not supported")
}

// Extension answers StatusExtension, records session-bind (also passing it
// to the upstream agent), and forwards anything else upstream.
func (s *session) Extension(extensionType string, contents []byte) ([]byte, error) {
	switch extensionType {
	case StatusExtension:
		if s.isForwarded() {
			return nil, agent.ErrExtensionUnsupported
		}
		return json.Marshal(s.a.status())
	case SessionBindExtension:
		b, err := parseSessionBind(contents)
		if err == nil {
			err = s.bind(b)
		}
		// Fail closed: a bind that can't be verified may be from a hop.
		if err != nil || b.forwarding {
			s.setForwarded()
		}
		if err != nil {
			s.logger().Warn("rejected session-bind", "err", err)
			s.record("session_bind_rejected", slog.String("reason", err.Error()))
			return nil, err
		}
		if up, uerr := s.upstream(); uerr == nil {
			if _, uerr := up.Extension(extensionType, contents); uerr != nil {
				s.a.log.Debug("upstream agent refused session-bind", "err", uerr)
			}
		}
		return nil, nil
	}
	up, err := s.upstream()
	if err != nil {
		return nil, agent.ErrExtensionUnsupported
	}
	return up.Extension(extensionType, contents)
}
