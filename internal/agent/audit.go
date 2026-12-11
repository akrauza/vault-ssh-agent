package agent

// The audit log is one JSON object per line, appended and synced before the
// agent acts. A signature that can't be recorded is not made.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

// auditFile appends to path, syncing each record. It reopens the file if it
// has been moved or removed, so records never go to a deleted file.
type auditFile struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

func (a *auditFile) open() error {
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", a.path)
	}
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err != nil {
		f.Close()
		return err
	}
	a.f = f
	return nil
}

func (a *auditFile) Write(b []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	onDisk, err1 := os.Lstat(a.path)
	held, err2 := a.f.Stat()
	if err1 != nil || err2 != nil || !os.SameFile(onDisk, held) {
		a.f.Close()
		if err := a.open(); err != nil {
			return 0, err
		}
	}
	n, err := a.f.Write(b)
	if err == nil {
		err = a.f.Sync()
	}
	return n, err
}

// OpenAudit starts recording to the audit log at path.
func (a *Agent) OpenAudit(path string) error {
	f := &auditFile{path: path}
	if err := f.open(); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	a.audit = slog.NewJSONHandler(f, nil)
	return nil
}

// Audit appends one record. Without an audit log it does nothing.
func (a *Agent) Audit(event string, attrs ...slog.Attr) error {
	if a.audit == nil {
		return nil
	}
	r := slog.NewRecord(a.now(), slog.LevelInfo, event, 0)
	r.AddAttrs(attrs...)
	err := a.audit.Handle(context.Background(), r)
	if err != nil {
		a.log.Error("writing the audit log", "event", event, "err", err)
		return errors.New("vault-ssh-agent: cannot write the audit log")
	}
	if a.console != nil {
		a.console(consoleLine(event, attrs))
	}
	return nil
}

// newSessionID identifies one client connection across log records.
func newSessionID() string {
	var b [8]byte
	rand.Read(b[:]) // never fails
	return hex.EncodeToString(b[:])
}

// record writes an audit record about this connection.
func (s *session) record(event string, attrs ...slog.Attr) error {
	who := []slog.Attr{slog.String("session", s.id), slog.String("socket", s.socket)}
	if s.pid != 0 {
		who = append(who, slog.Int("client_pid", s.pid), slog.String("client", s.process))
	}
	return s.a.Audit(event, append(who, attrs...)...)
}

// logger is the agent's log, tagged with this connection.
func (s *session) logger() *slog.Logger { return s.a.log.With("session", s.id) }

// destination describes where session-bind says the connection leads. The
// caller must not hold s.mu.
func (s *session) destination() []slog.Attr {
	s.mu.Lock()
	defer s.mu.Unlock()
	req := s.destinationLocked()
	return []slog.Attr{
		slog.String("host", req.Host),
		slog.String("host_key", req.Fingerprint),
		slog.Any("via", req.Via),
		slog.Bool("forwarded", s.forwarded),
	}
}

// loginAttrs describes a login request about to be signed.
func loginAttrs(req *userauthRequest) []slog.Attr {
	if req == nil {
		return nil
	}
	// The server only sees a hash of the exchange; this one ties records of
	// the same SSH session together.
	sum := sha256.Sum256(req.sessionID)
	attrs := []slog.Attr{slog.String("user", req.user), slog.String("ssh_session", hex.EncodeToString(sum[:8]))}
	if req.hostKey != nil {
		attrs = append(attrs, slog.String("request_host_key", hostFingerprint(req.hostKey)))
	}
	key := req.publicKey
	if c, ok := key.(*ssh.Certificate); ok {
		// sshd logs the serial, key ID and this key fingerprint.
		attrs = append(attrs, slog.Uint64("serial", c.Serial), slog.String("key_id", c.KeyId))
		attrs = append(attrs, validity(c)...)
		key = c.Key
	}
	return append(attrs, slog.String("key", ssh.FingerprintSHA256(key)))
}

// certificateAttrs describes a certificate Vault has just issued.
func certificateAttrs(profile string, c *ssh.Certificate, signed vault.Signed) []slog.Attr {
	return append(validity(c), []slog.Attr{
		slog.String("profile", profile),
		slog.Uint64("serial", c.Serial),
		slog.String("key_id", c.KeyId),
		slog.String("key", ssh.FingerprintSHA256(c.Key)),
		slog.Any("principals", c.ValidPrincipals),
		slog.String("token_accessor", signed.TokenAccessor),
		slog.String("vault_request_id", signed.RequestID),
	}...)
}

// validity is when a certificate can be used.
func validity(c *ssh.Certificate) []slog.Attr {
	return []slog.Attr{
		slog.String("valid_after", time.Unix(int64(c.ValidAfter), 0).UTC().Format(time.RFC3339)),
		slog.String("valid_before", validBefore(c).UTC().Format(time.RFC3339)),
		// Vault gives SSH certificates no lease; this is how long one lasts.
		slog.Int64("ttl_seconds", validBefore(c).Unix()-int64(c.ValidAfter)),
	}
}
