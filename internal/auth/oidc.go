package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/akrauza/vault-ssh-agent/internal/config"
)

// oidcTimeout bounds how long a login waits for the browser round trip.
const oidcTimeout = 3 * time.Minute

// OpenBrowser launches the user's browser; replaceable in tests.
var OpenBrowser = func(u string) error {
	cmd := "xdg-open"
	if runtime.GOOS == "darwin" {
		cmd = "open"
	}
	return exec.Command(cmd, u).Start()
}

// oidc implements the same browser flow as 'vault login -method=oidc':
// request an auth URL for our redirect URI, wait for the identity provider
// to redirect back to a local listener, then exchange the code for a token.
type oidc struct{ cfg config.Auth }

func (m *oidc) Unattended() bool { return true }
func (m *oidc) Describe() string { return describe(m.cfg) + " (browser)" }

type callback struct {
	query url.Values
	err   error
}

func (m *oidc) Login(ctx context.Context, c *api.Client, p Prompter) (*api.Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, oidcTimeout)
	defer cancel()

	redirect, err := url.Parse(m.cfg.RedirectURI)
	if err != nil {
		return nil, fmt.Errorf("parsing redirect_uri: %w", err)
	}
	// Listen before asking Vault so a busy port fails fast.
	ln, err := net.Listen("tcp", m.cfg.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("listening for OIDC callback on %s: %w", m.cfg.ListenAddress, err)
	}

	nonce, err := randomHex(20)
	if err != nil {
		ln.Close()
		return nil, err
	}
	req := map[string]any{"redirect_uri": m.cfg.RedirectURI, "client_nonce": nonce}
	if m.cfg.Role != "" {
		req["role"] = m.cfg.Role
	}
	sec, err := c.Logical().WriteWithContext(ctx, fmt.Sprintf("auth/%s/oidc/auth_url", m.cfg.Mount), req)
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("requesting OIDC auth URL: %w", err)
	}
	authURL, _ := sec.Data["auth_url"].(string)
	if authURL == "" {
		ln.Close()
		return nil, fmt.Errorf("Vault returned no auth_url; check that %q is in the role's allowed_redirect_uris", m.cfg.RedirectURI)
	}

	done := make(chan callback, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(redirect.Path, func(w http.ResponseWriter, r *http.Request) {
		// Providers may use response_mode=form_post, so accept both.
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		cb := callback{query: r.Form}
		if e := r.Form.Get("error"); e != "" {
			cb.err = fmt.Errorf("identity provider returned %s: %s", e, r.Form.Get("error_description"))
		}
		msg := "Signed in to Vault. You can close this window."
		if cb.err != nil {
			msg = "Login failed: " + cb.err.Error()
		}
		fmt.Fprintf(w, "<!doctype html><title>vault-ssh-agent</title><p>%s</p>", html.EscapeString(msg))
		select {
		case done <- cb:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	slog.Info("opening browser for OIDC login", "url", authURL)
	if p != nil {
		fmt.Printf("Complete the login in your browser. If it didn't open, visit:\n\n    %s\n\n", authURL)
	}
	if err := OpenBrowser(authURL); err != nil {
		slog.Warn("could not open browser", "err", err)
	}

	var cb callback
	select {
	case cb = <-done:
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("timed out after %s waiting for the OIDC callback", oidcTimeout)
		}
		return nil, ctx.Err()
	}
	if cb.err != nil {
		return nil, cb.err
	}

	q := map[string][]string{"client_nonce": {nonce}}
	for _, k := range []string{"state", "code", "id_token"} {
		if v := cb.query.Get(k); v != "" {
			q[k] = []string{v}
		}
	}
	sec, err = c.Logical().ReadWithDataWithContext(ctx, fmt.Sprintf("auth/%s/oidc/callback", m.cfg.Mount), q)
	if err != nil {
		return nil, fmt.Errorf("completing OIDC login: %w", err)
	}
	return sec, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
