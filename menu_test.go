package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akrauza/vault-ssh-agent/internal/agent"
	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/menubar"
	"github.com/akrauza/vault-ssh-agent/internal/sshconfig"
	"github.com/akrauza/vault-ssh-agent/internal/tokenstore"
	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

type fakeAgentState struct {
	status []agent.ProfileStatus
	events []agent.Event
}

func (f fakeAgentState) Status() []agent.ProfileStatus { return f.status }
func (f fakeAgentState) RecentEvents() []agent.Event   { return f.events }

func titles(items []menubar.Item) string {
	var out []string
	for _, it := range items {
		switch {
		case it.Separator:
			out = append(out, "---")
		case it.Action != nil && !it.Disabled:
			out = append(out, "["+it.Title+"]")
		default:
			out = append(out, it.Title)
		}
	}
	return strings.Join(out, "\n")
}

func newMenuModel(t *testing.T, method string, st fakeAgentState) *menuModel {
	t.Helper()
	auth := config.Auth{Method: method, Mount: method, Username: "u"}
	vc, err := vault.New(config.Vault{Address: "https://vault.example.com:8200", Auth: auth},
		&tokenstore.Memory{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	dir := t.TempDir()
	return &menuModel{
		fragment: filepath.Join(dir, "ssh_config"), userConfig: filepath.Join(dir, "config"),
		ctx: context.Background(), cfg: &config.Config{Vault: config.Vault{Address: "https://vault.example.com:8200"}},
		agent: st, vc: vc, quit: func() {}, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now: func() time.Time { return now },
	}
}

func TestMenuLoggedIn(t *testing.T) {
	now := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	m := newMenuModel(t, "oidc", fakeAgentState{
		status: []agent.ProfileStatus{
			{Name: "app_centos", Principals: []string{"centos"}},
			{Name: "app_ubuntu", Principals: []string{"ubuntu"}, ValidBefore: now.Add(12 * time.Minute)},
			{Name: "self", ValidBefore: now.Add(-time.Minute), LastError: "permission denied"},
		},
		events: []agent.Event{
			{Time: now.Add(-time.Minute), Destination: "app-01 via 192.0.2.10", Allowed: true, Profiles: []string{"app_ubuntu"}},
			{Time: now.Add(-2 * time.Minute), Destination: "unknown host SHA256:x"},
		},
	})
	m.info, m.infoAt = &vault.TokenInfo{DisplayName: "oidc-someone", TTL: 25 * time.Minute}, now.Add(-5*time.Minute)

	got := titles(m.Items())
	want := `Vault: vault.example.com:8200
Logged in as oidc-someone · 20m left
---
Certificates
centos (app_centos) · not signed yet
ubuntu (app_ubuntu) · valid 12m
self · error: permission denied
---
Recent Logins
SSH Config
---
[Log In Again…]
[Log Out]
[Open Configuration Folder]
---
[About Vault SSH Agent]
[Quit Vault SSH Agent]`
	if got != want {
		t.Errorf("menu:\n%s\n\nwant:\n%s", got, want)
	}
	if !m.Active() {
		t.Error("icon should be active when logged in")
	}
	var recent []menubar.Item
	for _, it := range m.Items() {
		if it.Title == "Recent Logins" {
			recent = it.Submenu
		}
	}
	if titles(recent) != "10:59  Allowed app_ubuntu → app-01 via 192.0.2.10\n10:58  Refused → unknown host SHA256:x" {
		t.Errorf("recent:\n%s", titles(recent))
	}
}

func TestMenuLoggedOutAndBusy(t *testing.T) {
	m := newMenuModel(t, "oidc", fakeAgentState{})
	m.infoErr = vault.ErrNoToken
	got := titles(m.Items())
	if !strings.Contains(got, "Not logged in\n") || !strings.Contains(got, "[Log In…]") || strings.Contains(got, "Log Out") {
		t.Errorf("logged-out menu:\n%s", got)
	}
	if m.Active() {
		t.Error("icon should be dimmed without a token")
	}
	m.busy = "Logging in…"
	if got := titles(m.Items()); !strings.Contains(got, "Logging in…\n") || strings.Contains(got, "[Log In…]") {
		t.Errorf("busy menu should disable login:\n%s", got)
	}
}

func TestMenuPasswordMethodNeedsTerminal(t *testing.T) {
	m := newMenuModel(t, "radius", fakeAgentState{})
	m.infoErr = vault.ErrNoToken
	if got := titles(m.Items()); !strings.Contains(got, "Log In… (run 'vault-ssh-agent login' in a terminal)") {
		t.Errorf("radius should point to the terminal:\n%s", got)
	}
}

func TestMenuInstallSSHConfig(t *testing.T) {
	origValidate := sshconfig.Validate
	sshconfig.Validate = func(string) error { return nil }
	t.Cleanup(func() { sshconfig.Validate = origValidate })

	m := newMenuModel(t, "oidc", fakeAgentState{})
	os.WriteFile(m.fragment, []byte("# fragment\n"), 0o644)
	sub := func() string {
		for _, it := range m.Items() {
			if it.Title == "SSH Config" {
				return titles(it.Submenu)
			}
		}
		return ""
	}
	if !strings.Contains(sub(), "[Add to ~/.ssh/config…]") {
		t.Fatalf("submenu:\n%s", sub())
	}

	asked := ""
	m.ask = func(_ context.Context, headline, summary, ok, cancel string) (bool, error) {
		asked = summary
		return false, nil
	}
	m.installSSHConfig()
	if _, err := os.Stat(m.userConfig); err == nil {
		t.Fatal("cancelled install must not touch ~/.ssh/config")
	}
	if !strings.Contains(asked, "Include "+m.fragment) {
		t.Errorf("prompt should show the exact line: %q", asked)
	}

	m.ask = func(context.Context, string, string, string, string) (bool, error) { return true, nil }
	m.installSSHConfig()
	if got, _ := os.ReadFile(m.userConfig); !strings.Contains(string(got), "Include "+m.fragment) {
		t.Fatalf("config = %q", got)
	}
	if s := sub(); !strings.Contains(s, "✓ Included in ~/.ssh/config") {
		t.Errorf("submenu after install:\n%s", s)
	}
	if got := titles(m.Items()); !strings.Contains(got, "✓ Added to ~/.ssh/config") {
		t.Errorf("notice missing:\n%s", got)
	}
}

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second: "0s", 45 * time.Second: "45s", 12 * time.Minute: "12m", 65 * time.Minute: "1h5m",
	} {
		if got := shortDuration(d); got != want {
			t.Errorf("shortDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestMenuAbout(t *testing.T) {
	m := newMenuModel(t, "oidc", fakeAgentState{})
	var headline, summary string
	m.ask = func(_ context.Context, h, s, _, _ string) (bool, error) {
		headline, summary = h, s
		return false, nil
	}
	m.about()
	if headline != "Vault SSH Agent" || !strings.Contains(summary, "Version "+version+" ("+commit+")") {
		t.Errorf("about dialog: %q %q", headline, summary)
	}
}
