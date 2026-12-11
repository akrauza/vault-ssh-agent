package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/akrauza/vault-ssh-agent/internal/agent"
	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/menubar"
	"github.com/akrauza/vault-ssh-agent/internal/sshconfig"
	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

// tokenRefresh is how often the menu's token status is re-checked.
const tokenRefresh = 30 * time.Second

// menuModel feeds the menu bar item. Items and Active run on the UI
// thread, so they only read cached state; Vault is queried in run.
type menuModel struct {
	ctx       context.Context
	cfg       *config.Config
	configDir string
	agent     interface {
		Status() []agent.ProfileStatus
		RecentEvents() []agent.Event
	}
	vc   *vault.Client
	quit func()
	log  *slog.Logger
	now  func() time.Time

	// SSH config: the generated fragment and the person's ~/.ssh/config.
	fragment   string
	userConfig string
	ask        func(ctx context.Context, headline, summary, ok, cancel string) (bool, error)

	mu      sync.Mutex
	info    *vault.TokenInfo
	infoErr error
	infoAt  time.Time
	busy    string // e.g. "Logging in…"
	lastErr string // last action failure, shown until the next success
	notice  string // last action success worth mentioning
}

func (m *menuModel) run(ctx context.Context) {
	m.refresh(ctx)
	t := time.NewTicker(tokenRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.refresh(ctx)
		}
	}
}

func (m *menuModel) refresh(ctx context.Context) {
	info, err := m.vc.Info(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.info, m.infoErr, m.infoAt = info, err, m.now()
}

func (m *menuModel) Active() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info != nil
}

func (m *menuModel) Items() []menubar.Item {
	m.mu.Lock()
	info, infoErr, infoAt, busy, lastErr := m.info, m.infoErr, m.infoAt, m.busy, m.lastErr
	m.mu.Unlock()
	now := m.now()

	items := []menubar.Item{{Title: "Vault: " + strings.TrimPrefix(strings.TrimPrefix(m.cfg.Vault.Address, "https://"), "http://")}}
	switch {
	case busy != "":
		items = append(items, menubar.Item{Title: busy})
	case info != nil:
		line := "Logged in as " + info.DisplayName
		if info.TTL > 0 {
			line += " · " + shortDuration(info.TTL-now.Sub(infoAt)) + " left"
		}
		items = append(items, menubar.Item{Title: line})
	case errors.Is(infoErr, vault.ErrNoToken):
		items = append(items, menubar.Item{Title: "Not logged in"})
	case infoErr != nil:
		items = append(items, menubar.Item{Title: "Vault unreachable"})
	default:
		items = append(items, menubar.Item{Title: "Checking…"})
	}
	m.mu.Lock()
	notice := m.notice
	m.mu.Unlock()
	if lastErr != "" {
		items = append(items, menubar.Item{Title: "⚠︎ " + truncate(lastErr, 60)})
	} else if notice != "" {
		items = append(items, menubar.Item{Title: "✓ " + truncate(notice, 60)})
	}

	items = append(items, menubar.Separator, menubar.Item{Title: "Certificates"})
	for _, p := range m.agent.Status() {
		label := p.Name
		if len(p.Principals) > 0 {
			label = strings.Join(p.Principals, ",") + " (" + p.Name + ")"
		}
		state := "not signed yet"
		if !p.ValidBefore.IsZero() {
			if left := p.ValidBefore.Sub(now); left > 0 {
				state = "valid " + shortDuration(left)
			} else {
				state = "expired"
			}
		}
		if p.LastError != "" && (p.ValidBefore.IsZero() || !p.ValidBefore.After(now)) {
			state = "error: " + truncate(p.LastError, 40)
		}
		items = append(items, menubar.Item{Title: label + " · " + state, Indent: 1})
	}

	var recent []menubar.Item
	for _, e := range m.agent.RecentEvents() {
		what := "Refused"
		if e.Allowed {
			what = "Allowed " + strings.Join(e.Profiles, ",")
		}
		recent = append(recent, menubar.Item{Title: fmt.Sprintf("%s  %s → %s", e.Time.Format("15:04"), what, e.Destination)})
	}
	if len(recent) == 0 {
		recent = []menubar.Item{{Title: "No logins yet"}}
	}
	items = append(items, menubar.Separator, menubar.Item{Title: "Recent Logins", Submenu: recent}, m.sshConfigItem(), menubar.Separator)

	login := menubar.Item{Title: "Log In…", Action: m.login, Disabled: busy != ""}
	if !m.vc.Unattended() {
		login = menubar.Item{Title: "Log In… (run 'vault-ssh-agent login' in a terminal)"}
	} else if info != nil {
		login.Title = "Log In Again…"
	}
	items = append(items, login)
	if info != nil {
		items = append(items, menubar.Item{Title: "Log Out", Action: m.logout, Disabled: busy != ""})
	}
	items = append(items,
		menubar.Item{Title: "Open Configuration Folder", Action: m.openConfig},
		menubar.Separator,
		menubar.Item{Title: "About " + appName, Action: m.about},
		menubar.Item{Title: "Quit " + appName, Action: m.quit},
	)
	return items
}

func (m *menuModel) sshConfigItem() menubar.Item {
	add := menubar.Item{Title: "Add to ~/.ssh/config…", Action: m.installSSHConfig}
	if sshconfig.Installed(m.userConfig, m.fragment) {
		add = menubar.Item{Title: "✓ Included in ~/.ssh/config"}
	}
	return menubar.Item{Title: "SSH Config", Submenu: []menubar.Item{
		add,
		{Title: "Copy to Clipboard", Action: m.copySSHConfig},
		{Title: "Show Generated File", Action: m.showSSHConfig},
	}}
}

func (m *menuModel) installSSHConfig() {
	line := sshconfig.IncludeLine(m.fragment)
	ok, err := m.ask(m.ctx, "Add vault-ssh-agent to ~/.ssh/config?",
		"This adds the line\n\n    "+line+"\n\nat the top of ~/.ssh/config, so logins as your Vault accounts use the agent. "+
			"A backup is saved as ~/.ssh/config.vault-ssh-agent.bak, and the change is undone if ssh rejects it.",
		"Add", "Cancel")
	if err != nil || !ok {
		if err != nil {
			m.log.Warn("ssh config prompt", "err", err)
		}
		return
	}
	m.done("Added to ~/.ssh/config", "Adding to ~/.ssh/config", sshconfig.Install(m.userConfig, m.fragment))
}

func (m *menuModel) copySSHConfig() {
	data, err := os.ReadFile(m.fragment)
	if err == nil {
		err = copyText(string(data))
	}
	m.done("SSH config copied to the clipboard", "Copying the SSH config", err)
}

func (m *menuModel) showSSHConfig() {
	if err := exec.Command("open", "-R", m.fragment).Run(); err != nil {
		m.log.Warn("revealing ssh config", "err", err)
	}
}

// done records the outcome of a menu action for the next time the menu opens.
func (m *menuModel) done(success, op string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastErr, m.notice = "", ""
	if err != nil {
		m.lastErr = op + " failed: " + err.Error()
		m.log.Warn(op+" failed", "err", err)
		return
	}
	m.notice = success
}

func (m *menuModel) setBusy(s string) {
	m.mu.Lock()
	m.busy = s
	m.mu.Unlock()
}

func (m *menuModel) finish(op string, err error) {
	m.mu.Lock()
	m.busy = ""
	m.lastErr, m.notice = "", ""
	if err != nil {
		m.lastErr = op + " failed: " + err.Error()
	}
	m.mu.Unlock()
	if err != nil {
		m.log.Warn(op+" from menu failed", "err", err)
	}
	m.refresh(m.ctx)
}

func (m *menuModel) login() {
	m.setBusy("Logging in…")
	m.finish("Log in", m.vc.Login(m.ctx, nil))
}

func (m *menuModel) logout() {
	m.setBusy("Logging out…")
	err := m.vc.Logout(m.ctx)
	if errors.Is(err, vault.ErrNoToken) {
		err = nil
	}
	m.finish("Log out", err)
}

func (m *menuModel) openConfig() {
	if err := exec.Command("open", m.configDir).Run(); err != nil {
		m.log.Warn("opening configuration folder", "err", err)
	}
}

// about shows which build is running, with a button to copy that for a bug
// report.
func (m *menuModel) about() {
	exe, err := executable()
	if err != nil {
		exe = "unknown location"
	}
	build := fmt.Sprintf("Version %s (%s)", version, commit)
	copyDetails, err := m.ask(m.ctx, appName,
		build+"\n\nAn SSH agent for short-lived certificates signed by HashiCorp Vault.\n\n"+exe,
		"Copy Details", "Close")
	if err != nil {
		m.log.Warn("about dialog", "err", err)
		return
	}
	if copyDetails {
		m.done("Version details copied", "Copying the version details", copyText(appName+" "+build+"\n"+exe+"\n"))
	}
}

// copyText puts s on the clipboard.
func copyText(s string) error {
	cmd := exec.Command("pbcopy")
	cmd.Stdin = strings.NewReader(s)
	return cmd.Run()
}

// shortDuration renders 1h5m, 12m or 45s.
func shortDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
