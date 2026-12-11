package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

// fakeCA plays Vault's ssh/sign endpoint.
type fakeCA struct {
	signer ssh.Signer
	calls  atomic.Int32
	fail   atomic.Bool
	ttl    time.Duration
	// keyOverride, when set, is signed instead of the requested key.
	keyOverride ssh.PublicKey
	mu          sync.Mutex
	last        vault.SignRequest
}

func newFakeCA(t *testing.T) *fakeCA {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCA{signer: s, ttl: 10 * time.Minute}
}

func (f *fakeCA) SignKey(_ context.Context, req vault.SignRequest) (vault.Signed, error) {
	cert, err := f.sign(req)
	return vault.Signed{Certificate: cert, RequestID: "req-1", TokenAccessor: "acc-1"}, err
}

func (f *fakeCA) sign(req vault.SignRequest) (string, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.last = req
	f.mu.Unlock()
	if f.fail.Load() {
		return "", errors.New("vault unavailable")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		return "", err
	}
	if f.keyOverride != nil {
		pub = f.keyOverride
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          uint64(f.calls.Load()),
		CertType:        ssh.UserCert,
		KeyId:           "test",
		ValidPrincipals: req.Principals,
		ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(f.ttl).Unix()),
		Permissions:     ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, f.signer); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(cert)), nil
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func testProfiles() []*config.Profile {
	return []*config.Profile{
		{Name: "app_centos", Mount: "ssh-client-signer", Role: "app_centos", Principals: []string{"centos"}, KeyType: "ecdsa"},
		{Name: "app_ubuntu", Mount: "ssh-client-signer", Role: "app_ubuntu", Principals: []string{"ubuntu"}, KeyType: "ed25519",
			Extensions: []string{"permit-pty", "permit-port-forwarding"}},
	}
}

// serveSocket runs a on a temp unix socket and returns its path.
func serveSocket(t *testing.T, serve func(net.Listener)) string {
	t.Helper()
	// Not t.TempDir(): unix socket paths are limited to ~104 bytes on macOS.
	dir, err := os.MkdirTemp("", "vsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serve(ln)
	return path
}

// startUpstream runs an x/crypto keyring as the upstream agent, holding one key.
func startUpstream(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	kr := agent.NewKeyring()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := kr.Add(agent.AddedKey{PrivateKey: k, Comment: "upstream"}); err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(k.Public())
	path := serveSocket(t, func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(kr, c)
		}
	})
	return path, pub
}

func startAgent(t *testing.T, ca *fakeCA, upstream string) (*Agent, agent.ExtendedAgent) {
	t.Helper()
	a, err := New(testProfiles(), ca, 2*time.Minute, upstream, discard)
	if err != nil {
		t.Fatal(err)
	}
	return a, dialAgent(t, a, "")
}

func dialAgent(t *testing.T, a *Agent, profile string) agent.ExtendedAgent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	path := serveSocket(t, func(ln net.Listener) { a.Serve(ctx, ln, scopeFor(profile)) })
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return agent.NewClient(conn)
}

// scopeFor mirrors the daemon's sockets: "" is agent.sock, otherwise a
// single-profile socket. Tests run without an approver, so nothing prompts.
func scopeFor(profile string) Scope {
	if profile == "" {
		return Scope{Upstream: true, Prompt: PromptChoose}
	}
	return Scope{Profiles: []string{profile}, Prompt: PromptConfirm}
}

func TestProfileSocketOffersOnlyThatProfile(t *testing.T) {
	ca := newFakeCA(t)
	up, _ := startUpstream(t)
	a, err := New(testProfiles(), ca, 2*time.Minute, up, discard)
	if err != nil {
		t.Fatal(err)
	}
	client := dialAgent(t, a, "app_ubuntu")
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !strings.HasPrefix(keys[0].Comment, CommentPrefix+"app_ubuntu ") {
		t.Fatalf("profile socket listed %d keys: %v", len(keys), keys)
	}
	if got := ca.calls.Load(); got != 1 {
		t.Errorf("sign calls = %d; only the socket's own profile should be signed", got)
	}

	// The other profile's key is not usable through this socket.
	all := dialAgent(t, a, "")
	allKeys, _ := all.List()
	for _, k := range allKeys {
		if strings.HasPrefix(k.Comment, CommentPrefix+"app_centos ") {
			pk, _ := ssh.ParsePublicKey(k.Blob)
			if _, err := client.Sign(pk, loginData("sid", "centos", k.Blob, nil)); err == nil {
				t.Error("profile socket signed with another profile's key")
			}
		}
	}

	if err := a.Serve(context.Background(), nil, Scope{Profiles: []string{"nope"}}); err == nil {
		t.Error("serving an unknown profile should fail")
	}
}

func TestListOffersCertificatesThenUpstream(t *testing.T) {
	ca := newFakeCA(t)
	up, upKey := startUpstream(t)
	_, client := startAgent(t, ca, up)

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 {
		t.Fatalf("got %d keys, want 2 certs + 1 upstream", len(keys))
	}
	for i, want := range []string{"app_centos", "app_ubuntu"} {
		pk, err := ssh.ParsePublicKey(keys[i].Blob)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := pk.(*ssh.Certificate); !ok {
			t.Errorf("key %d is not a certificate", i)
		}
		if !strings.HasPrefix(keys[i].Comment, CommentPrefix+want+" ") {
			t.Errorf("key %d comment = %q", i, keys[i].Comment)
		}
	}
	if string(keys[2].Blob) != string(upKey.Marshal()) {
		t.Error("third key should be the upstream key")
	}
	if got := ca.calls.Load(); got != 2 {
		t.Errorf("sign calls = %d, want 2", got)
	}
	if ca.last.Mount != "ssh-client-signer" {
		t.Errorf("mount = %q", ca.last.Mount)
	}
}

func TestCertificatesAreCachedAndRefreshed(t *testing.T) {
	ca := newFakeCA(t)
	a, client := startAgent(t, ca, "")

	if _, err := client.List(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.List(); err != nil {
		t.Fatal(err)
	}
	if got := ca.calls.Load(); got != 2 {
		t.Fatalf("sign calls after two lists = %d, want 2 (cached)", got)
	}

	// Within refresh_before of expiry: re-sign.
	a.now = func() time.Time { return time.Now().Add(9 * time.Minute) }
	if _, err := client.List(); err != nil {
		t.Fatal(err)
	}
	if got := ca.calls.Load(); got != 4 {
		t.Fatalf("sign calls after nearing expiry = %d, want 4", got)
	}
}

func TestShortTTLRefreshesAtTwoThirds(t *testing.T) {
	ca := newFakeCA(t)
	ca.ttl = 90 * time.Second // shorter than refresh_before (2m)
	a, client := startAgent(t, ca, "")
	client.List()
	client.List()
	if got := ca.calls.Load(); got != 2 {
		t.Fatalf("a TTL below refresh_before must not re-sign on every request; calls = %d", got)
	}
	a.now = func() time.Time { return time.Now().Add(70 * time.Second) }
	client.List()
	if got := ca.calls.Load(); got != 4 {
		t.Fatalf("calls = %d, want re-sign past two thirds of lifetime", got)
	}
}

func TestRefreshFailureKeepsValidCertificate(t *testing.T) {
	ca := newFakeCA(t)
	a, client := startAgent(t, ca, "")
	client.List()

	ca.fail.Store(true)
	a.now = func() time.Time { return time.Now().Add(9 * time.Minute) }
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("still-valid certificates should be offered while Vault is down; got %d", len(keys))
	}

	// Within retryAfter, Vault isn't asked again.
	calls := ca.calls.Load()
	client.List()
	if ca.calls.Load() != calls {
		t.Error("failed refresh retried before retryAfter")
	}

	// After expiry and with Vault still failing, nothing is offered.
	a.now = func() time.Time { return time.Now().Add(20 * time.Minute) }
	keys, _ = client.List()
	if len(keys) != 0 {
		t.Fatalf("expired certificates must not be offered; got %d", len(keys))
	}
}

func TestRejectsCertificateForWrongKey(t *testing.T) {
	ca := newFakeCA(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	ca.keyOverride, _ = ssh.NewPublicKey(other.Public())
	_, client := startAgent(t, ca, "")
	keys, _ := client.List()
	if len(keys) != 0 {
		t.Fatalf("certificate for a foreign key must be rejected; got %d keys", len(keys))
	}
}

func TestSignRoutesToProfileOrUpstream(t *testing.T) {
	ca := newFakeCA(t)
	up, upKey := startUpstream(t)
	_, client := startAgent(t, ca, up)
	keys, _ := client.List()
	data := []byte("challenge")

	for _, k := range keys {
		pk, _ := ssh.ParsePublicKey(k.Blob)
		// Vault keys sign only login requests; upstream keys sign anything.
		data := data
		if c, ok := pk.(*ssh.Certificate); ok {
			data = loginData("sid", c.ValidPrincipals[0], k.Blob, nil)
		}
		sig, err := client.Sign(pk, data)
		if err != nil {
			t.Fatalf("%s: %v", k.Comment, err)
		}
		verifyKey := pk
		if c, ok := pk.(*ssh.Certificate); ok {
			verifyKey = c.Key
		}
		if err := verifyKey.Verify(data, sig); err != nil {
			t.Errorf("%s: bad signature: %v", k.Comment, err)
		}
	}
	if _, err := client.Sign(upKey, data); err != nil {
		t.Errorf("upstream sign: %v", err)
	}

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(stranger.Public())
	if _, err := client.Sign(sp, data); err == nil {
		t.Error("signing with an unknown key should fail")
	}
}

func TestRSASignatureFlags(t *testing.T) {
	ca := newFakeCA(t)
	profiles := []*config.Profile{{Name: "rsa", Mount: "ssh", Role: "rsa", Principals: []string{"u"}, KeyType: "rsa"}}
	a, err := New(profiles, ca, time.Minute, "", discard)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signWithFlags(a.profiles[0].signer, []byte("x"), agent.SignatureFlagRsaSha512)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != ssh.KeyAlgoRSASHA512 {
		t.Errorf("format = %q, want %q", sig.Format, ssh.KeyAlgoRSASHA512)
	}
}

func TestLockHidesAndRefusesProfiles(t *testing.T) {
	ca := newFakeCA(t)
	_, client := startAgent(t, ca, "")
	keys, _ := client.List()
	pk, _ := ssh.ParsePublicKey(keys[0].Blob)

	if err := client.Lock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if keys, _ := client.List(); len(keys) != 0 {
		t.Errorf("locked agent listed %d keys", len(keys))
	}
	if _, err := client.Sign(pk, loginData("sid", "centos", keys[0].Blob, nil)); err == nil {
		t.Error("locked agent signed")
	}
	if err := client.Unlock([]byte("nope")); err == nil {
		t.Error("unlock with wrong passphrase succeeded")
	}
	if err := client.Unlock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if keys, _ := client.List(); len(keys) != 2 {
		t.Errorf("unlocked agent listed %d keys", len(keys))
	}
}

func TestAddAndRemoveGoUpstream(t *testing.T) {
	ca := newFakeCA(t)
	up, _ := startUpstream(t)
	_, client := startAgent(t, ca, up)

	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(agent.AddedKey{PrivateKey: k, Comment: "added"}); err != nil {
		t.Fatal(err)
	}
	keys, _ := client.List()
	if len(keys) != 4 {
		t.Fatalf("got %d keys after add, want 4", len(keys))
	}
	pk, _ := ssh.ParsePublicKey(keys[0].Blob)
	if err := client.Remove(pk); err == nil {
		t.Error("removing a profile key should fail")
	}
}

func TestNoUpstream(t *testing.T) {
	ca := newFakeCA(t)
	_, client := startAgent(t, ca, filepath.Join(t.TempDir(), "missing.sock"))
	keys, err := client.List()
	if err != nil || len(keys) != 2 {
		t.Fatalf("missing upstream should be ignored: %d keys, %v", len(keys), err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(agent.AddedKey{PrivateKey: k}); err == nil {
		t.Error("add without upstream should fail")
	}
}

func TestStatusExtensionDoesNotSign(t *testing.T) {
	ca := newFakeCA(t)
	_, client := startAgent(t, ca, "")
	resp, err := client.Extension(StatusExtension, nil)
	if err != nil {
		t.Fatal(err)
	}
	var st []ProfileStatus
	if err := json.Unmarshal(resp, &st); err != nil {
		t.Fatal(err)
	}
	if len(st) != 2 || !st[0].ValidBefore.IsZero() {
		t.Fatalf("unexpected status before any list: %+v", st)
	}
	if ca.calls.Load() != 0 {
		t.Error("status must not trigger signing")
	}
	client.List()
	resp, _ = client.Extension(StatusExtension, nil)
	json.Unmarshal(resp, &st)
	if st[1].ValidBefore.IsZero() || st[1].Role != "ssh-client-signer/sign/app_ubuntu" {
		t.Errorf("status after list: %+v", st[1])
	}
}

// TestSSHHandshake runs a real SSH server that trusts the fake CA and checks
// that each profile authenticates only as its own principal.
func TestSSHHandshake(t *testing.T) {
	ca := newFakeCA(t)
	_, client := startAgent(t, ca, "")

	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return string(auth.Marshal()) == string(ca.signer.PublicKey().Marshal())
		},
	}
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostKey)
	srvCfg := &ssh.ServerConfig{PublicKeyCallback: checker.Authenticate}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if sc, chans, reqs, err := ssh.NewServerConn(c, srvCfg); err == nil {
					go ssh.DiscardRequests(reqs)
					go func() {
						for ch := range chans {
							ch.Reject(ssh.Prohibited, "test")
						}
					}()
					sc.Close()
				}
			}()
		}
	}()

	dial := func(user string) error {
		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(client.Signers)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		}
		c, err := ssh.Dial("tcp", ln.Addr().String(), cfg)
		if err == nil {
			c.Close()
		}
		return err
	}
	for _, user := range []string{"ubuntu", "centos"} {
		if err := dial(user); err != nil {
			t.Errorf("login as %s: %v", user, err)
		}
	}
	if err := dial("root"); err == nil {
		t.Error("login as root should fail: no profile has that principal")
	}
}
