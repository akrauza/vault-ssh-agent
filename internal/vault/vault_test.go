package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/tokenstore"
)

// fakeVault implements the handful of endpoints the client uses.
type fakeVault struct {
	mu       sync.Mutex
	tokens   map[string]int // token -> ttl seconds
	allowed  map[string]bool
	hits     map[string]int
	nextTok  string
	loginTTL int
	renewTTL int
}

func newFakeVault() *fakeVault {
	return &fakeVault{
		tokens:   map[string]int{},
		allowed:  map[string]bool{"app_ubuntu": true},
		hits:     map[string]int{},
		nextTok:  "s.login",
		loginTTL: 3600,
		renewTTL: 3600,
	}
}

func (f *fakeVault) count(k string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[k]
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	tok := r.Header.Get("X-Vault-Token")
	ttl, valid := f.tokens[tok]
	deny := func() {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"errors":["permission denied"]}`)
	}
	reply := func(v any) { json.NewEncoder(w).Encode(v) }

	switch {
	case strings.HasPrefix(path, "auth/userpass/login/"):
		f.hits["login"]++
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["password"] != "hunter2" {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"errors":["invalid username or password"]}`)
			return
		}
		f.tokens[f.nextTok] = f.loginTTL
		reply(map[string]any{"auth": map[string]any{
			"client_token": f.nextTok, "accessor": "acc-login", "lease_duration": f.loginTTL, "renewable": true, "policies": []string{"default"}}})
	case path == "auth/token/lookup-self":
		f.hits["lookup"]++
		if !valid {
			deny()
			return
		}
		reply(map[string]any{"data": map[string]any{
			"ttl": ttl, "accessor": "acc-lookup", "renewable": true, "policies": []string{"default"}, "display_name": "oidc-test"}})
	case path == "auth/token/renew-self":
		f.hits["renew"]++
		if !valid {
			deny()
			return
		}
		f.tokens[tok] = f.renewTTL
		reply(map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": f.renewTTL, "renewable": true}})
	case path == "auth/token/revoke-self":
		f.hits["revoke"]++
		delete(f.tokens, tok)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(path, "ssh-client-signer/sign/"):
		f.hits["sign"]++
		if !valid || !f.allowed[strings.TrimPrefix(path, "ssh-client-signer/sign/")] {
			deny()
			return
		}
		reply(map[string]any{"request_id": "req-9", "data": map[string]any{"signed_key": "ssh-ed25519-cert-v01@openssh.com AAAA", "serial_number": "1"}})
	default:
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"errors":["no handler for `+path+`"]}`)
	}
}

func newClient(t *testing.T, f *fakeVault, a config.Auth, store tokenstore.Store) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	t.Setenv("VAULT_TOKEN", "must-not-be-used")
	if a.Method == "" {
		a = config.Auth{Method: "userpass", Mount: "userpass", Username: "jdoe", PasswordEnv: "TEST_VAULT_PW"}
		t.Setenv("TEST_VAULT_PW", "hunter2")
	}
	c, err := New(config.Vault{Address: srv.URL, Auth: a}, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var req = SignRequest{Mount: "ssh-client-signer", Role: "app_ubuntu", PublicKey: "ssh-ed25519 AAAA", Principals: []string{"ubuntu"}}

func TestNoTokenWithoutAutoLogin(t *testing.T) {
	f := newFakeVault()
	c := newClient(t, f, config.Auth{}, &tokenstore.Memory{})
	if _, err := c.SignKey(context.Background(), req); !errors.Is(err, ErrNoToken) {
		t.Fatalf("err = %v, want ErrNoToken", err)
	}
	if f.count("login") != 0 || f.count("sign") != 0 {
		t.Error("nothing should be sent to Vault without a token")
	}
}

func TestEnvTokenIsIgnored(t *testing.T) {
	f := newFakeVault()
	f.tokens["must-not-be-used"] = 3600
	c := newClient(t, f, config.Auth{}, &tokenstore.Memory{})
	if _, err := c.SignKey(context.Background(), req); !errors.Is(err, ErrNoToken) {
		t.Fatalf("VAULT_TOKEN must not be used; err = %v", err)
	}
}

func TestAutoLoginOnlyWhenSigning(t *testing.T) {
	f := newFakeVault()
	store := &tokenstore.Memory{}
	c := newClient(t, f, config.Auth{}, store)
	c.AutoLogin = true

	// The keep-alive path never logs in.
	if err := c.KeepAlive(context.Background()); !errors.Is(err, ErrNoToken) {
		t.Fatalf("KeepAlive err = %v", err)
	}
	if f.count("login") != 0 {
		t.Fatal("KeepAlive must not log in")
	}

	if _, err := c.SignKey(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if f.count("login") != 1 || store.Token != "s.login" {
		t.Fatalf("expected one login storing s.login; logins=%d store=%q", f.count("login"), store.Token)
	}
	c.SignKey(context.Background(), req)
	if f.count("login") != 1 {
		t.Error("second sign should reuse the token")
	}
}

func TestExpiredTokenWaitsUntilNeeded(t *testing.T) {
	f := newFakeVault()
	store := &tokenstore.Memory{Token: "s.old"}
	f.tokens["s.old"] = 3600
	c := newClient(t, f, config.Auth{}, store)
	c.AutoLogin = true
	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Token expires server-side and locally.
	delete(f.tokens, "s.old")
	c.mu.Lock()
	c.expires = time.Now().Add(-time.Second)
	c.mu.Unlock()

	if err := c.KeepAlive(context.Background()); !errors.Is(err, ErrNoToken) {
		t.Fatalf("KeepAlive err = %v", err)
	}
	if f.count("login") != 0 {
		t.Fatal("an expired token must not trigger a login until a certificate is needed")
	}
	if _, err := c.SignKey(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if f.count("login") != 1 {
		t.Errorf("logins = %d, want 1", f.count("login"))
	}
}

func TestInteractiveMethodNeverPromptsFromDaemon(t *testing.T) {
	f := newFakeVault()
	c := newClient(t, f, config.Auth{Method: "userpass", Mount: "userpass", Username: "jdoe"}, &tokenstore.Memory{})
	c.AutoLogin = true
	_, err := c.SignKey(context.Background(), req)
	if !errors.Is(err, ErrNoToken) || !strings.Contains(err.Error(), "needs a terminal") {
		t.Fatalf("err = %v", err)
	}
	if f.count("login") != 0 {
		t.Error("no login should be attempted")
	}
}

func TestPermissionDeniedKeepsToken(t *testing.T) {
	f := newFakeVault()
	f.tokens["s.ok"] = 3600
	store := &tokenstore.Memory{Token: "s.ok"}
	c := newClient(t, f, config.Auth{}, store)

	denied := req
	denied.Role = "app_centos"
	_, err := c.SignKey(context.Background(), denied)
	if err == nil || errors.Is(err, ErrNoToken) {
		t.Fatalf("err = %v, want a permission error that keeps the token", err)
	}
	if _, err := c.SignKey(context.Background(), req); err != nil {
		t.Fatalf("token should still work for an allowed role: %v", err)
	}
}

func TestRevokedTokenIsDropped(t *testing.T) {
	f := newFakeVault()
	f.tokens["s.ok"] = 3600
	c := newClient(t, f, config.Auth{}, &tokenstore.Memory{Token: "s.ok"})
	c.AutoLogin = true
	if _, err := c.SignKey(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	delete(f.tokens, "s.ok") // revoked elsewhere
	if _, err := c.SignKey(context.Background(), req); !errors.Is(err, ErrNoToken) {
		t.Fatalf("err = %v, want ErrNoToken", err)
	}
	// The next request logs in afresh.
	if _, err := c.SignKey(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if f.count("login") != 1 {
		t.Errorf("logins = %d, want 1", f.count("login"))
	}
}

func TestRenewsPastHalfLife(t *testing.T) {
	f := newFakeVault()
	f.tokens["s.ok"] = 100
	c := newClient(t, f, config.Auth{}, &tokenstore.Memory{Token: "s.ok"})
	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.count("renew") != 0 {
		t.Fatal("fresh token should not be renewed")
	}
	c.mu.Lock()
	c.expires = time.Now().Add(40 * time.Second)
	c.mu.Unlock()
	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.count("renew") != 1 {
		t.Fatalf("renews = %d, want 1", f.count("renew"))
	}

	// Once renewal stops extending the token (max TTL), stop asking.
	f.renewTTL = 10
	c.mu.Lock()
	c.expires = time.Now().Add(40 * time.Second)
	c.mu.Unlock()
	c.KeepAlive(context.Background())
	c.KeepAlive(context.Background())
	if f.count("renew") != 2 {
		t.Errorf("renews = %d, want 2 (capped after no extension)", f.count("renew"))
	}
}

func TestLoginBackoff(t *testing.T) {
	f := newFakeVault()
	c := newClient(t, f, config.Auth{}, &tokenstore.Memory{})
	t.Setenv("TEST_VAULT_PW", "wrong")
	c.AutoLogin = true
	if _, err := c.SignKey(context.Background(), req); err == nil {
		t.Fatal("login with a bad password should fail")
	}
	c.SignKey(context.Background(), req)
	if f.count("login") != 1 {
		t.Errorf("logins = %d; a failed login must back off", f.count("login"))
	}
}

func TestLogout(t *testing.T) {
	f := newFakeVault()
	f.tokens["s.ok"] = 3600
	store := &tokenstore.Memory{Token: "s.ok"}
	c := newClient(t, f, config.Auth{}, store)
	if err := c.KeepAlive(context.Background()); err != nil { // load it into memory
		t.Fatal(err)
	}
	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.count("revoke") != 1 || store.Token != "" {
		t.Errorf("revoke=%d store=%q", f.count("revoke"), store.Token)
	}
	if _, err := c.SignKey(context.Background(), req); !errors.Is(err, ErrNoToken) {
		t.Errorf("after logout the in-memory token must be gone; err = %v", err)
	}
}

// The audit log needs what identifies a signing request in Vault's own log,
// both after a login and with a token loaded from the store.
func TestSignReportsVaultIdentifiers(t *testing.T) {
	for want, stored := range map[string]string{"acc-lookup": "s.ok", "acc-login": ""} {
		f := newFakeVault()
		if stored != "" {
			f.tokens[stored] = 3600
		}
		c := newClient(t, f, config.Auth{}, &tokenstore.Memory{Token: stored})
		c.AutoLogin = true
		got, err := c.SignKey(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if got.TokenAccessor != want || got.RequestID != "req-9" {
			t.Errorf("accessor=%q request=%q, want %q req-9", got.TokenAccessor, got.RequestID, want)
		}
	}
}

func TestRecordsLoginTokenUseAndLogout(t *testing.T) {
	f := newFakeVault()
	store := &tokenstore.Memory{}
	var got []string
	record := func(event string, attrs ...slog.Attr) {
		line := event
		for _, a := range attrs {
			if a.Key == "result" || a.Key == "token_accessor" {
				line += " " + a.Value.String()
			}
			if strings.Contains(a.Value.String(), "s.") && a.Key != "reason" {
				t.Errorf("%s looks like it carries a token: %v", event, a)
			}
		}
		got = append(got, line)
	}
	c := newClient(t, f, config.Auth{}, store)
	c.Record = record
	if err := c.Login(context.Background(), nil); err != nil {
		t.Fatal(err)
	}

	// A second agent finds that token in the store.
	later := newClient(t, f, config.Auth{}, store)
	later.Record = record
	if err := later.KeepAlive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := later.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}

	want := []string{"vault_login ok acc-login", "vault_token_loaded acc-lookup", "vault_logout acc-lookup"}
	if !slices.Equal(got, want) {
		t.Errorf("records = %q, want %q", got, want)
	}
}
