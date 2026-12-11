package auth

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"

	"github.com/akrauza/vault-ssh-agent/internal/config"
)

func TestOIDCLogin(t *testing.T) {
	var gotNonce, gotRedirect, gotRole string
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/oidc/oidc/auth_url":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			gotNonce, gotRedirect, gotRole = body["client_nonce"], body["redirect_uri"], body["role"]
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"auth_url": "https://idp.example/authorize?state=st8"}})
		case "/v1/auth/oidc/oidc/callback":
			q := r.URL.Query()
			if q.Get("state") != "st8" || q.Get("code") != "c0de" || q.Get("client_nonce") != gotNonce {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"errors":["bad callback: `+r.URL.RawQuery+`"]}`)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": "s.oidc", "lease_duration": 3600}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer vault.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	redirect := "http://" + addr + "/oidc/callback"

	// Stand in for the browser: the IdP redirects straight back.
	t.Cleanup(restoreBrowser())
	var browserURL string
	OpenBrowser = func(u string) error {
		browserURL = u
		go http.Get(redirect + "?state=st8&code=c0de")
		return nil
	}

	c, _ := api.NewClient(&api.Config{Address: vault.URL})
	c.ClearToken()
	m, _ := New(config.Auth{Method: "oidc", Mount: "oidc", Role: "default", ListenAddress: addr, RedirectURI: redirect})
	sec, err := m.Login(context.Background(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Auth.ClientToken != "s.oidc" {
		t.Errorf("token = %q", sec.Auth.ClientToken)
	}
	if gotRedirect != redirect || gotRole != "default" || gotNonce == "" {
		t.Errorf("auth_url request: redirect=%q role=%q nonce=%q", gotRedirect, gotRole, gotNonce)
	}
	if !strings.HasPrefix(browserURL, "https://idp.example/") {
		t.Errorf("browser opened %q", browserURL)
	}
}

func TestOIDCProviderError(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"auth_url": "https://idp.example/a"}})
	}))
	defer vault.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	redirect := "http://" + addr + "/oidc/callback"
	t.Cleanup(restoreBrowser())
	OpenBrowser = func(string) error {
		go http.Get(redirect + "?error=access_denied&error_description=" + url.QueryEscape("user said no"))
		return nil
	}

	c, _ := api.NewClient(&api.Config{Address: vault.URL})
	m, _ := New(config.Auth{Method: "oidc", Mount: "oidc", ListenAddress: addr, RedirectURI: redirect})
	_, err := m.Login(context.Background(), c, nil)
	if err == nil || !strings.Contains(err.Error(), "user said no") {
		t.Fatalf("err = %v", err)
	}
}

func TestPasswordMethodsNeedTerminal(t *testing.T) {
	for _, method := range []string{"userpass", "ldap", "radius"} {
		m, _ := New(config.Auth{Method: method, Mount: method, Username: "u"})
		if m.Unattended() {
			t.Errorf("%s without a password source should not be unattended", method)
		}
		if _, err := m.Login(context.Background(), nil, nil); err != ErrNeedsTerminal {
			t.Errorf("%s: err = %v, want ErrNeedsTerminal", method, err)
		}
	}
}

func restoreBrowser() func() {
	orig := OpenBrowser
	return func() { OpenBrowser = orig }
}

type staticPrompter string

func (s staticPrompter) Prompt(string, bool) (string, error) { return string(s), nil }

func TestRadiusLogin(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/v1/auth/radius/login/jdoe" || body["password"] != "pw" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "s.radius"}})
	}))
	defer vault.Close()
	c, _ := api.NewClient(&api.Config{Address: vault.URL})
	m, _ := New(config.Auth{Method: "radius", Mount: "radius", Username: "jdoe"})
	sec, err := m.Login(context.Background(), c, staticPrompter("pw"))
	if err != nil || sec.Auth.ClientToken != "s.radius" {
		t.Fatalf("sec=%v err=%v", sec, err)
	}
}
