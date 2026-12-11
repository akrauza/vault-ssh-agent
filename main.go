// Command vault-ssh-agent is an SSH agent that offers short-lived
// certificates signed by HashiCorp Vault, using its own Vault token kept in
// the OS secret store.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	sshagent "golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"

	"github.com/akrauza/vault-ssh-agent/internal/agent"
	"github.com/akrauza/vault-ssh-agent/internal/auth"
	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/menubar"
	"github.com/akrauza/vault-ssh-agent/internal/prompt"
	"github.com/akrauza/vault-ssh-agent/internal/sshconfig"
	"github.com/akrauza/vault-ssh-agent/internal/tokenstore"
	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

var (
	version = "dev"
	commit  = "none"
)

// keepAliveInterval is how often the daemon checks whether its token needs
// renewing; it never logs in from this loop.
const keepAliveInterval = 5 * time.Minute

const usage = `Usage: vault-ssh-agent [-config FILE] [-v] COMMAND
       vault-ssh-agent --version

Commands:
  install   install as a macOS app, set it up and start it at login
  uninstall remove the app, keeping the configuration and audit log
  setup     log in, discover the signing roles you can use, write the config
  serve     run the agent
  login     log in to Vault and store the agent's token
  logout    revoke the agent's token and remove it from the secret store
  status    show the token and the certificates the agent is offering
  test-dialog  show the approval dialogs with sample data (no Vault, no login)

Options:
`

func main() {
	if runtime.GOOS == "darwin" {
		if exe, err := executable(); err == nil && openedAsApp(os.Args[1:], exe, term.IsTerminal(int(os.Stdin.Fd()))) {
			ctx := context.Background()
			in, err := newInstaller(config.DefaultPath())
			if err == nil {
				err = in.opened(ctx, prompt.Ask)
			}
			if err != nil && !errors.Is(err, prompt.ErrCancelled) {
				// Nobody sees standard error when an app is opened.
				_, _ = prompt.Ask(ctx, appName+" didn't finish", err.Error(), "OK", "Close")
			}
			return
		}
	}

	fs := flag.NewFlagSet("vault-ssh-agent", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath(), "configuration file")
	verbose := fs.Bool("v", false, "debug logging")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage); fs.PrintDefaults() }
	fs.Parse(os.Args[1:])

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	cmd := fs.Arg(0)
	// The daemon logs JSON for collectors; the other commands are read by
	// the person running them.
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler = slog.NewTextHandler(os.Stderr, opts)
	var systemLog func(string)
	if cmd == "serve" {
		handler = slog.NewJSONHandler(os.Stdout, opts)
		systemLog = agent.SystemLog(slog.New(handler))
		handler = agent.ConsoleHandler(handler, systemLog)
	}
	log := slog.New(handler)
	slog.SetDefault(log)

	if *showVersion {
		fmt.Printf("vault-ssh-agent %s (%s)\n", version, commit)
		return
	}
	if cmd == "" {
		fs.Usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cmd == "test-dialog" {
		if err := testDialog(ctx); err != nil {
			fatal(err)
		}
		return
	}

	// A build step, so it isn't in the usage text.
	if cmd == "bundle" {
		if err := runBundle(fs.Args()[1:]); err != nil {
			fatal(err)
		}
		return
	}

	if cmd == "install" || cmd == "uninstall" {
		if runtime.GOOS != "darwin" {
			fatal(fmt.Errorf("%s is for macOS; on Linux see examples/vault-ssh-agent.service", cmd))
		}
		command := runInstall
		if cmd == "uninstall" {
			command = runUninstall
		}
		if err := command(ctx, *cfgPath, fs.Args()[1:]); err != nil {
			fatal(err)
		}
		return
	}

	// setup runs before a usable config exists.
	if cmd == "setup" {
		if err := runSetup(ctx, *cfgPath, fs.Args()[1:]); err != nil {
			fatal(err)
		}
		return
	}

	cfg, err := config.Load(*cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		fatal(fmt.Errorf("no configuration at %s; run 'vault-ssh-agent setup' first", *cfgPath))
	}
	if err != nil {
		fatal(err)
	}
	store, err := tokenstore.New(cfg.Vault.Address)
	if err != nil {
		fatal(err)
	}
	vc, err := vault.New(cfg.Vault, store, log)
	if err != nil {
		fatal(err)
	}

	switch cmd {
	case "serve":
		sfs := flag.NewFlagSet("serve", flag.ExitOnError)
		noMenu := sfs.Bool("no-menu-bar", false, "don't show the macOS menu bar item")
		sfs.Parse(fs.Args()[1:])
		showMenu := *cfg.MenuBar && !*noMenu
		err = serve(ctx, cfg, filepath.Dir(*cfgPath), vc, log, systemLog, showMenu)
	case "login":
		// Prompt only if a terminal is available; unattended methods don't need one.
		var p auth.Prompter
		if u, closeTTY, terr := newTTYUI(); terr == nil {
			defer closeTTY()
			p = u
		}
		err = vc.Login(ctx, p)
		if err == nil {
			fmt.Printf("Logged in with %s; token stored in %s.\n", vc.MethodName(), vc.StoreName())
		}
	case "logout":
		err = vc.Logout(ctx)
		if err == nil {
			fmt.Printf("Token revoked and removed from %s.\n", vc.StoreName())
		}
	case "status":
		err = status(ctx, cfg, vc)
	default:
		fs.Usage()
		os.Exit(2)
	}
	if err != nil {
		fatal(err)
	}
}

// testDialog shows both approval dialogs with made-up data and prints the
// answers, so people can see what a login prompt looks like.
func testDialog(ctx context.Context) error {
	ap, err := prompt.New()
	if err != nil {
		return err
	}
	sample := agent.Approval{
		Host:        "build-01.example.internal",
		Fingerprint: "SHA256:SAMPLEonlyNotARealHostKeyxxxxxxxxxxxxxxxxx",
		Via:         []string{"bastion.example.internal"},
		Accounts: []agent.Account{
			{Profile: "app_ubuntu", Role: "ssh-client-signer/sign/app_ubuntu", Principals: []string{"ubuntu"}},
			{Profile: "app_centos", Role: "ssh-client-signer/sign/app_centos", Principals: []string{"centos"}},
		},
	}
	ctx, cancel := context.WithTimeout(ctx, agent.ApprovalTimeout)
	defer cancel()
	fmt.Println("Showing the account chooser (used for forwarded logins)...")
	i, err := ap.Choose(ctx, sample)
	switch {
	case err != nil:
		fmt.Println("  error:", err)
	case i < 0:
		fmt.Println("  cancelled")
	default:
		fmt.Println("  chose", sample.Accounts[i].Profile)
	}
	sample.Via = nil
	sample.Accounts = sample.Accounts[:1]
	fmt.Println("Showing the Allow/Deny prompt (used for direct and jump logins)...")
	ok, err := ap.Confirm(ctx, sample)
	switch {
	case err != nil:
		fmt.Println("  error:", err)
	default:
		fmt.Println("  allowed:", ok)
	}
	return nil
}

// quietLogger keeps interactive commands' output to what they print,
// surfacing only warnings.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "vault-ssh-agent:", err)
	os.Exit(1)
}

func serve(ctx context.Context, cfg *config.Config, configDir string, vc *vault.Client, log *slog.Logger, systemLog func(string), showMenu bool) error {
	vc.AutoLogin = *cfg.AutoLogin

	upstream := cfg.UpstreamAgent
	switch upstream {
	case "":
		upstream = os.Getenv("SSH_AUTH_SOCK")
	case "none":
		upstream = ""
	}
	if upstream != "" && filepath.Dir(filepath.Clean(upstream)) == filepath.Clean(cfg.SocketDir) {
		log.Warn("upstream agent is one of this agent's own sockets; disabling pass-through", "upstream", upstream)
		upstream = ""
	}

	a, err := agent.New(cfg.SortedProfiles(), vc, time.Duration(cfg.RefreshBefore), upstream, log)
	if err != nil {
		return err
	}

	if err := a.OpenAudit(cfg.AuditLog); err != nil {
		return err
	}
	a.MirrorAudit(systemLog)
	// A record that can't be written is logged; signing then fails anyway.
	vc.Record = func(event string, attrs ...slog.Attr) { _ = a.Audit(event, attrs...) }

	if *cfg.Confirm {
		ap, err := prompt.New()
		if err != nil {
			return fmt.Errorf("a dialog is needed to approve logins: %w", err)
		}
		a.SetApprover(ap)
	}
	if home, err := os.UserHomeDir(); err == nil {
		a.SetKnownHosts([]string{filepath.Join(home, ".ssh", "known_hosts"), "/etc/ssh/ssh_known_hosts"})
	}

	// agent.sock offers every profile (asking which account) plus the
	// upstream agent's keys; <profile>.sock and users/<user>.sock offer a
	// fixed set (asking Allow/Deny).
	sockets := map[string]agent.Scope{cfg.Socket(): {Upstream: true, Prompt: agent.PromptChoose}}
	// forward.sock is for ForwardAgent. Without a prompt, another host could
	// use every certificate, so it only exists when logins are confirmed.
	if *cfg.Confirm {
		sockets[cfg.ForwardSocket()] = agent.Scope{Prompt: agent.PromptChoose, Forwarded: true}
	}
	names := make([]string, 0, len(cfg.Profiles))
	for _, p := range cfg.SortedProfiles() {
		sockets[cfg.ProfileSocket(p.Name)] = agent.Scope{Profiles: []string{p.Name}, Prompt: agent.PromptConfirm}
		names = append(names, p.Name)
	}
	users := []string{}
	for user, profiles := range cfg.UserProfiles() {
		path := cfg.UserSocket(user)
		if path == "" {
			log.Warn("principal can't be used as a socket name; skipping its users/ socket", "principal", user)
			continue
		}
		sockets[path] = agent.Scope{Profiles: profiles, Prompt: agent.PromptConfirm}
		users = append(users, user)
	}
	sort.Strings(users)
	removeStaleSockets(cfg.UserSocketDir(), sockets, log)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, len(sockets))
	for path, scope := range sockets {
		ln, err := listen(path)
		if err != nil {
			return err
		}
		defer os.Remove(path)
		go func() { errc <- a.Serve(ctx, ln, scope) }()
	}

	go keepAlive(ctx, vc, log)

	if path, err := sshconfig.Write(cfg); err != nil {
		log.Warn("writing ssh_config fragment", "err", err)
	} else if !sshconfig.Installed(sshconfig.UserConfigPath(), path) {
		log.Info("add the agent to ssh with: " + sshconfig.IncludeLine(path) + " (at the top of ~/.ssh/config)")
	}

	if err := a.Audit("agent_start", slog.String("version", version), slog.Int("pid", os.Getpid()),
		slog.Bool("confirm", *cfg.Confirm)); err != nil {
		return err
	}
	log.Info("vault-ssh-agent listening", "audit_log", cfg.AuditLog, "socket_dir", cfg.SocketDir, "profiles", strings.Join(names, ","),
		"users", strings.Join(users, ","), "confirm", *cfg.Confirm,
		"upstream", upstream, "auth", vc.MethodName(), "token_store", vc.StoreName())
	// Stop everything if any listener fails; Serve returns nil on shutdown.
	done := make(chan error, 1)
	go func() {
		done <- <-errc
		cancel()
	}()

	if showMenu {
		// The menu bar item runs AppKit's event loop on this goroutine, which
		// is pinned to the main thread (see main_darwin.go). It returns when
		// ctx is cancelled: a signal, a listener failure, or Quit.
		m := &menuModel{ctx: ctx, cfg: cfg, configDir: configDir, agent: a, vc: vc, quit: cancel, log: log, now: time.Now,
			fragment: sshconfig.Path(cfg), userConfig: sshconfig.UserConfigPath(), ask: prompt.Ask}
		go m.run(ctx)
		if err := menubar.Run(ctx, m); err != nil && !errors.Is(err, menubar.ErrUnsupported) {
			log.Warn("menu bar item unavailable", "err", err)
		}
	}
	<-ctx.Done()
	return <-done
}

// removeStaleSockets deletes sockets in dir left by an earlier run for
// users no longer configured.
func removeStaleSockets(dir string, keep map[string]agent.Scope, log *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if _, ok := keep[path]; ok || !strings.HasSuffix(e.Name(), ".sock") {
			continue
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			continue // live: another agent owns it
		}
		if err := os.Remove(path); err == nil {
			log.Info("removed stale socket", "path", path)
		}
	}
}

// listen creates the agent socket, refusing to replace a live one.
func listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return nil, fmt.Errorf("an agent is already listening on %s", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	old := syscall.Umask(0o077)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	return ln, os.Chmod(path, 0o600)
}

func keepAlive(ctx context.Context, vc *vault.Client, log *slog.Logger) {
	t := time.NewTicker(keepAliveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := vc.KeepAlive(ctx); err != nil && !errors.Is(err, vault.ErrNoToken) {
				log.Warn("token keep-alive", "err", err)
			}
		}
	}
}

func status(ctx context.Context, cfg *config.Config, vc *vault.Client) error {
	fmt.Printf("Vault:       %s\n", cfg.Vault.Address)
	fmt.Printf("Auth:        %s\n", vc.MethodName())
	fmt.Printf("Token store: %s\n", vc.StoreName())
	info, err := vc.Info(ctx)
	switch {
	case errors.Is(err, vault.ErrNoToken):
		fmt.Println("Token:       none (logs in when a certificate is next needed, or run 'vault-ssh-agent login')")
	case err != nil:
		fmt.Printf("Token:       error: %v\n", err)
	default:
		ttl := "never expires"
		if info.TTL > 0 {
			ttl = "expires in " + info.TTL.Round(time.Second).String()
		}
		fmt.Printf("Token:       %s, %s, renewable=%t\n", info.DisplayName, ttl, info.Renewable)
		fmt.Printf("Policies:    %s\n", strings.Join(info.Policies, ", "))
	}

	fmt.Printf("Audit log:   %s\n", cfg.AuditLog)
	fmt.Printf("\nAgent:       %s\n", cfg.Socket())
	conn, err := net.Dial("unix", cfg.Socket())
	if err != nil {
		fmt.Println("             not running")
		return nil
	}
	defer conn.Close()
	// The status extension reports cached state; it never signs or logs in.
	resp, err := sshagent.NewClient(conn).Extension(agent.StatusExtension, nil)
	if err != nil {
		return fmt.Errorf("querying agent: %w", err)
	}
	var profiles []agent.ProfileStatus
	if err := json.Unmarshal(resp, &profiles); err != nil {
		return fmt.Errorf("decoding agent status: %w", err)
	}
	for _, p := range profiles {
		state := "no certificate yet (signed when ssh next asks)"
		if !p.ValidBefore.IsZero() {
			if left := time.Until(p.ValidBefore); left > 0 {
				state = fmt.Sprintf("valid until %s (%s left)", p.ValidBefore.Format(time.Kitchen), left.Round(time.Second))
			} else {
				state = "expired (re-signed when ssh next asks)"
			}
		}
		fmt.Printf("  %-20s %-32s principals=%-20s %s\n", p.Name, p.Role, strings.Join(p.Principals, ","), state)
		if p.LastError != "" {
			fmt.Printf("  %-20s last error: %s\n", "", p.LastError)
		}
	}
	return nil
}
