package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/prompt"
	"github.com/akrauza/vault-ssh-agent/internal/sshconfig"
)

const (
	// bundleID names the app, its code signature and its LaunchAgent. The
	// Makefile and CI sign with the same identifier.
	bundleID = "com.krauza.apps.vault-ssh-agent"
	// appName is what macOS shows in the Keychain window, so the bundle and
	// the executable inside it both use it.
	appName = "Vault SSH Agent"
	cliName = "vault-ssh-agent"
	// oldAgentLabel is the label of the hand-installed example plist.
	oldAgentLabel = "local.vault-ssh-agent"
)

//go:embed assets/AppIcon.icns
var appIcon []byte

// installer installs the running binary as a macOS app, for one person or in
// /Applications, and starts it with launchd. Everything else it adds (the
// command, the LaunchAgent, the configuration) is always per person.
type installer struct {
	home    string
	source  string // the binary being installed
	cfgPath string
	uid     int
	out     io.Writer
	system  string // /Applications
	global  bool   // the app goes in system rather than ~/Applications

	// run executes launchctl and codesign; attached runs the installed
	// binary and sudo on this terminal; confirm asks a yes/no question that
	// is "no" without one. Tests replace all three.
	confirm  func(question string) (bool, error)
	run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	attached func(ctx context.Context, name string, args ...string) error
	wait     time.Duration // between launchctl retries
	gui      dialogs       // set when opened as an app, with no terminal
	// newDialogs makes the windows an opened app asks through.
	newDialogs func() dialogs
}

func newInstaller(cfgPath string) (*installer, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	source, err := executable()
	if err != nil {
		return nil, err
	}
	cfgPath, err = filepath.Abs(cfgPath)
	if err != nil {
		return nil, err
	}
	in := &installer{
		system:     "/Applications",
		newDialogs: func() dialogs { return prompt.Forms{} },
		home:       home, source: source, cfgPath: cfgPath, uid: os.Getuid(), out: os.Stdout, wait: time.Second,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
		attached: func(ctx context.Context, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			return cmd.Run()
		},
	}
	in.confirm = func(question string) (bool, error) {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return false, nil
		}
		u := &ui{r: newLineReader(os.Stdin), w: in.out, fd: -1}
		return u.confirm(question, false)
	}
	in.global = in.installedGlobally()
	return in, nil
}

// installedGlobally reports whether the app to upgrade or remove is the one in
// /Applications: it is when that is the copy running, or the only one.
func (in *installer) installedGlobally() bool {
	switch in.source {
	case in.exeAt(true):
		return true
	case in.exeAt(false):
		return false
	}
	return in.ours(in.appAt(true)) && !in.ours(in.appAt(false))
}

// executable is the running binary with symlinks resolved.
func executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

func (in *installer) appAt(global bool) string {
	dir := filepath.Join(in.home, "Applications")
	if global {
		dir = in.system
	}
	return filepath.Join(dir, appName+".app")
}
func (in *installer) exeAt(global bool) string {
	return filepath.Join(in.appAt(global), "Contents", "MacOS", appName)
}
func (in *installer) app() string  { return in.appAt(in.global) }
func (in *installer) exe() string  { return in.exeAt(in.global) }
func (in *installer) link() string { return filepath.Join(in.home, ".local", "bin", cliName) }
func (in *installer) plist() string {
	return filepath.Join(in.home, "Library", "LaunchAgents", bundleID+".plist")
}
func (in *installer) logFile() string {
	return filepath.Join(in.home, "Library", "Logs", cliName+".log")
}
func (in *installer) domain() string  { return fmt.Sprintf("gui/%d", in.uid) }
func (in *installer) service() string { return in.domain() + "/" + bundleID }

func (in *installer) printf(format string, a ...any) { fmt.Fprintf(in.out, format, a...) }

// runInstall implements 'install'.
func runInstall(ctx context.Context, cfgPath string, args []string) error {
	if err := refuseRoot("install"); err != nil {
		return err
	}
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	global := fs.Bool("global", false, "install in /Applications, for every user of this Mac (needs an admin account)")
	user := fs.Bool("user", false, "install in ~/Applications, for you only (the default for a new install)")
	fs.Parse(args)
	if *global && *user {
		return errors.New("choose -global or -user, not both")
	}
	in, err := newInstaller(cfgPath)
	if err != nil {
		return err
	}
	switch {
	case *global || *user:
		in.global = *global
	case term.IsTerminal(int(os.Stdin.Fd())):
		// Without a terminal an upgrade stays where it is.
		if err := in.chooseLocation(&ui{r: newLineReader(os.Stdin), w: in.out, fd: -1}); err != nil {
			return err
		}
	}
	return in.install(ctx)
}

// refuseRoot stops 'sudo vault-ssh-agent install', which would leave this
// person's files owned by root.
func refuseRoot(command string) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("run %s without sudo; it asks for your password when it needs it", command)
	}
	return nil
}

// sudo runs one command as root, asking for a password if sudo needs one.
func (in *installer) sudo(ctx context.Context, args ...string) error {
	if err := in.attached(ctx, "/usr/bin/sudo", args...); err != nil {
		return fmt.Errorf("sudo %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// elevate runs commands as root: with sudo on a terminal, and otherwise all
// at once behind one macOS password window.
func (in *installer) elevate(ctx context.Context, commands ...[]string) error {
	if in.gui == nil {
		for _, c := range commands {
			if err := in.sudo(ctx, c...); err != nil {
				return err
			}
		}
		return nil
	}
	lines := make([]string, len(commands))
	for i, c := range commands {
		words := make([]string, len(c))
		for j, w := range c {
			words[j] = shellQuote(w)
		}
		lines[i] = strings.Join(words, " ")
	}
	return in.gui.Admin(ctx, appName+" needs an administrator to change "+in.system+".", strings.Join(lines, " && "))
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// chooseLocation asks where the app should go, defaulting to where it is now.
func (in *installer) chooseLocation(u *ui) error {
	current := "user"
	if in.global {
		current = "global"
	}
	answer, err := u.choose("Install for", []choice{
		{"user", "just you, in ~/Applications"},
		{"global", "every user of this Mac, in /Applications (needs an admin account)"},
	}, current)
	if err != nil {
		return err
	}
	in.global = answer == "global"
	return nil
}

// runUninstall implements 'uninstall'.
func runUninstall(ctx context.Context, cfgPath string, args []string) error {
	if err := refuseRoot("uninstall"); err != nil {
		return err
	}
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	fs.Parse(args)
	in, err := newInstaller(cfgPath)
	if err != nil {
		return err
	}
	return in.uninstall(ctx)
}

func (in *installer) install(ctx context.Context) (err error) {
	old := filepath.Join(in.home, "Library", "LaunchAgents", oldAgentLabel+".plist")
	if _, err := os.Stat(old); err == nil {
		return fmt.Errorf("an earlier LaunchAgent would start a second copy; remove it first:\n"+
			"    launchctl bootout %s/%s; rm %s", in.domain(), oldAgentLabel, old)
	}
	// Someone else's global install already put the app in place; only their
	// own command, configuration and LaunchAgent are needed.
	inPlace := in.global && in.source == in.exe()
	var staged string
	if !inPlace {
		// Build and check the new app before stopping the agent, so a refusal
		// leaves it, and the installed app, as they were.
		if err := in.checkTarget(ctx); err != nil {
			return err
		}
		var cleanup func()
		if staged, cleanup, err = in.stage(ctx); err != nil {
			return err
		}
		defer cleanup()
	}
	if err := in.stop(ctx); err != nil {
		return err
	}
	// If anything below fails, start the agent that was there before again.
	defer func() {
		if _, missing := os.Stat(in.plist()); err != nil && missing == nil {
			_, _ = in.run(ctx, "launchctl", "bootstrap", in.domain(), in.plist())
		}
	}()
	if !inPlace {
		if err := in.place(ctx, staged); err != nil {
			return err
		}
	}
	in.printf("Installed %s\n", in.app())
	in.addLink()

	// The installed binary does the login, so the Keychain item is its own.
	_, err = os.Stat(in.cfgPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		args := []string{"-config", in.cfgPath, "setup", "-from-install"}
		if in.gui != nil {
			args = append(args, "-gui")
		}
		if err := in.attached(ctx, in.exe(), args...); err != nil {
			if in.gui != nil {
				return prompt.ErrCancelled // setup already said why
			}
			return fmt.Errorf("setup did not finish (%w); run install again", err)
		}
	case err != nil:
		return err
	default:
		if err := in.sshConfig(ctx); err != nil {
			return err
		}
	}

	if err := in.start(ctx); err != nil {
		return err
	}
	in.removeOtherCopy(ctx)
	in.printf("\n%s is running and will start when you log in; look for the key in the menu bar.\n", appName)
	in.printf("Log: %s\n", in.logFile())
	return nil
}

// sshConfig offers the Include for an existing configuration, as setup does.
func (in *installer) sshConfig(ctx context.Context) error {
	cfg, err := config.Load(in.cfgPath)
	if err != nil {
		return err
	}
	u := &ui{w: in.out, fd: -1, auto: true} // without a terminal, change nothing
	if term.IsTerminal(int(os.Stdin.Fd())) {
		u.auto, u.r = false, newLineReader(os.Stdin)
	}
	if in.gui != nil {
		u = newDialogUI(ctx, in.gui)
	}
	offerSSHConfig(u, cfg)
	return nil
}

// stop unloads the LaunchAgent and makes sure no other agent holds the
// socket.
func (in *installer) stop(ctx context.Context) error {
	// Fails when nothing is loaded, which is fine.
	_, _ = in.run(ctx, "launchctl", "bootout", in.service())

	cfg, err := config.Load(in.cfgPath)
	if err != nil {
		return nil // not set up, so no agent can be running from it
	}
	for try := 0; ; try++ {
		c, err := net.Dial("unix", cfg.Socket())
		if err != nil {
			return nil
		}
		c.Close()
		if try == 5 {
			return fmt.Errorf("an agent is still listening on %s; stop it (Ctrl-C, or Quit in its menu) and run this again", cfg.Socket())
		}
		time.Sleep(in.wait)
	}
}

// checkTarget makes sure the app can be written where it's wanted. For
// /Applications that means getting sudo's password prompt out of the way.
func (in *installer) checkTarget(ctx context.Context) error {
	if err := in.checkOurs(in.app()); err != nil {
		return err
	}
	if in.global && in.gui != nil {
		return nil // macOS asks for the password when the app is copied
	}
	if in.global {
		in.printf("Installing in %s needs your password.\n", in.system)
		if err := in.sudo(ctx, "-v"); err != nil {
			return fmt.Errorf("%w\n-global needs an administrator; have one run it, or use -user", err)
		}
		return nil
	}
	dir := filepath.Dir(in.app())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	probe, err := os.MkdirTemp(dir, ".vault-ssh-agent-")
	if err != nil {
		return fmt.Errorf("can't write to %s: %w", dir, err)
	}
	return os.Remove(probe)
}

// removeOtherCopy deletes the app from the location it was moved from.
func (in *installer) removeOtherCopy(ctx context.Context) {
	other := in.appAt(!in.global)
	if !in.ours(other) {
		return
	}
	removed, err := in.removeApp(ctx, !in.global)
	switch {
	case err != nil:
		in.printf("warning: removing %s: %v\n", other, err)
	case removed:
		in.printf("Removed %s\n", other)
	}
}

// removeApp deletes one copy of the app. The shared one may be in use by
// other people, so it needs a yes as well as a password.
func (in *installer) removeApp(ctx context.Context, global bool) (removed bool, err error) {
	app := in.appAt(global)
	if !global {
		return true, os.RemoveAll(app)
	}
	ok, err := in.confirm(fmt.Sprintf("Remove %s? Other users of this Mac lose it too.", app))
	if err != nil {
		return false, err
	}
	if !ok {
		in.printf("Kept %s\n", app)
		return false, nil
	}
	return true, in.elevate(ctx, []string{"/bin/rm", "-rf", app})
}

// placeShared copies the staged app into /Applications, owned by root so that
// nothing running as one user can change what the others run.
func (in *installer) placeShared(ctx context.Context, staged string) error {
	next := filepath.Join(in.system, ".vault-ssh-agent-new.app")
	return in.elevate(ctx, [][]string{
		{"/bin/rm", "-rf", next},
		{"/usr/bin/ditto", staged, next},
		{"/usr/sbin/chown", "-R", "root:wheel", next},
		{"/bin/chmod", "-R", "u=rwX,go=rX", next},
		{"/bin/rm", "-rf", in.app()},
		{"/bin/mv", next, in.app()},
	}...)
}

// stage prepares the new app in a temporary directory and checks that macOS
// will run it.
func (in *installer) stage(ctx context.Context) (staged string, cleanup func(), err error) {
	parent := filepath.Dir(in.app())
	if in.global {
		parent = "" // the system temporary directory; /Applications needs sudo
	}
	tmp, err := os.MkdirTemp(parent, ".vault-ssh-agent-")
	if err != nil {
		return "", nil, err
	}
	remove := func() { os.RemoveAll(tmp) }
	defer func() {
		if err != nil {
			remove()
		}
	}()
	staged = filepath.Join(tmp, appName+".app")

	if app, ok := signedApp(in.source); ok {
		// Copied as it is: its signature covers the whole app.
		if err := os.CopyFS(staged, os.DirFS(app)); err != nil {
			return "", nil, err
		}
	} else if err := in.signBare(ctx, staged); err != nil {
		return "", nil, err
	}
	if out, err := in.run(ctx, "codesign", "--verify", "--strict", staged); err != nil {
		return "", nil, fmt.Errorf("macOS would not run the new app, so nothing was changed: %v: %s", err, bytes.TrimSpace(out))
	}
	return staged, remove, nil
}

// signBare builds an app around a binary that isn't in one, which works only
// for an ad-hoc signature: a real identity can't be applied to the app here,
// and macOS kills a binary whose signature doesn't cover the app around it.
func (in *installer) signBare(ctx context.Context, staged string) error {
	if !in.adHocSigned(ctx, in.source) {
		return fmt.Errorf("%s is signed but is not inside a signed app; install from the "+
			"vault-ssh-agent-darwin-*.tar.gz release instead", in.source)
	}
	if err := writeBundle(staged, in.source); err != nil {
		return err
	}
	if out, err := in.run(ctx, "codesign", "--force", "--options", "runtime", "--identifier", bundleID,
		"--sign", "-", staged); err != nil {
		return fmt.Errorf("signing the app: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// signedApp returns the app that exe is the program of, if it has been signed
// as a whole.
func signedApp(exe string) (string, bool) {
	app, ok := strings.CutSuffix(exe, filepath.FromSlash("/Contents/MacOS/"+appName))
	if !ok {
		return "", false
	}
	_, err := os.Stat(filepath.Join(app, "Contents", "_CodeSignature", "CodeResources"))
	return app, err == nil
}

// writeBundle writes an unsigned app around the binary at source. It runs on
// Linux too, where CI builds the app it then signs.
func writeBundle(app, source string) error {
	binary, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{"Contents/MacOS/" + appName, binary, 0o755},
		{"Contents/Info.plist", infoPlist(version), 0o644},
		{"Contents/Resources/AppIcon.icns", appIcon, 0o644},
	} {
		path := filepath.Join(app, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

// runBundle implements 'bundle', the build step that makes the app.
func runBundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ExitOnError)
	binary := fs.String("binary", "", "macOS binary to put in the app")
	out := fs.String("out", "", "directory to create the app in")
	fs.Parse(args)
	if *binary == "" || *out == "" {
		return errors.New("bundle needs -binary and -out")
	}
	app := filepath.Join(*out, appName+".app")
	if err := os.RemoveAll(app); err != nil {
		return err
	}
	return writeBundle(app, *binary)
}

// place moves the staged app to where it belongs.
func (in *installer) place(ctx context.Context, staged string) error {
	if in.global {
		return in.placeShared(ctx, staged)
	}
	if err := os.RemoveAll(in.app()); err != nil {
		return err
	}
	return os.Rename(staged, in.app())
}

// ours reports whether app exists and this program made it.
func (in *installer) ours(app string) bool {
	data, err := os.ReadFile(filepath.Join(app, "Contents", "Info.plist"))
	return err == nil && bytes.Contains(data, []byte("<string>"+bundleID+"</string>"))
}

// checkOurs refuses to replace or remove an app this program didn't make.
func (in *installer) checkOurs(app string) error {
	if _, err := os.Lstat(app); errors.Is(err, os.ErrNotExist) || in.ours(app) {
		return nil
	}
	return fmt.Errorf("%s exists but isn't this app; move it away first", app)
}

// adHocSigned reports whether path has no real signing identity.
func (in *installer) adHocSigned(ctx context.Context, path string) bool {
	out, err := in.run(ctx, "codesign", "-dv", path)
	return err != nil || bytes.Contains(out, []byte("Signature=adhoc"))
}

// ownsLink reports whether the command link is a symlink into the app.
func (in *installer) ownsLink() bool {
	target, err := os.Readlink(in.link())
	return err == nil && (target == in.exeAt(false) || target == in.exeAt(true))
}

// addLink puts the command on the PATH. Failures are warnings.
func (in *installer) addLink() {
	if target, _ := os.Readlink(in.link()); target != in.exe() {
		if in.ownsLink() {
			os.Remove(in.link()) // it points at the other location
		}
		if _, err := os.Lstat(in.link()); err == nil {
			in.printf("warning: %s already exists; leaving it alone\n", in.link())
			return
		}
		err := os.MkdirAll(filepath.Dir(in.link()), 0o755)
		if err == nil {
			err = os.Symlink(in.exe(), in.link())
		}
		if err != nil {
			in.printf("warning: linking %s: %v\n", in.link(), err)
			return
		}
	}
	dir := filepath.Dir(in.link())
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.Clean(p) == dir {
			return
		}
	}
	in.printf("To run '%s' by name, add to ~/.zshrc:\n    export PATH=\"$HOME/.local/bin:$PATH\"\n", cliName)
}

// start writes the LaunchAgent and loads it.
func (in *installer) start(ctx context.Context) error {
	for _, dir := range []string{filepath.Dir(in.plist()), filepath.Dir(in.logFile())} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(in.plist(), in.launchAgent(), 0o644); err != nil {
		return err
	}
	_, _ = in.run(ctx, "launchctl", "enable", in.service())
	// bootout returns before the old job is gone, so bootstrap may need retries.
	for try := 0; ; try++ {
		out, err := in.run(ctx, "launchctl", "bootstrap", in.domain(), in.plist())
		if err == nil {
			return nil
		}
		if try == 5 {
			return fmt.Errorf("launchctl bootstrap: %v: %s", err, bytes.TrimSpace(out))
		}
		time.Sleep(in.wait)
	}
}

var plistAuthSock = regexp.MustCompile(`<key>SSH_AUTH_SOCK</key>\s*<string>([^<]*)</string>`)

// upstreamSocket is a non-default ssh-agent to keep passing through. launchd
// only knows about Apple's, so one set in the shell has to be recorded.
func (in *installer) upstreamSocket() string {
	ours := filepath.Join(in.home, ".vault-ssh-agent")
	if cfg, err := config.Load(in.cfgPath); err == nil {
		ours = cfg.SocketDir
	}
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock != "" && !strings.Contains(sock, "com.apple.launchd") && filepath.Dir(sock) != filepath.Clean(ours) {
		return sock
	}
	// Keep what an earlier install recorded.
	if old, err := os.ReadFile(in.plist()); err == nil {
		if m := plistAuthSock.FindSubmatch(old); m != nil {
			return strings.ReplaceAll(string(m[1]), "&amp;", "&")
		}
	}
	return ""
}

func (in *installer) launchAgent() []byte {
	var env string
	for _, v := range [][2]string{
		{"SSH_AUTH_SOCK", in.upstreamSocket()},
		{"VAULT_SSH_AGENT_HOME", os.Getenv("VAULT_SSH_AGENT_HOME")},
	} {
		if v[1] != "" {
			env += "    <key>" + v[0] + "</key>\n    <string>" + xmlText(v[1]) + "</string>\n"
		}
	}
	if env != "" {
		env = "  <key>EnvironmentVariables</key>\n  <dict>\n" + env + "  </dict>\n"
	}
	// SuccessfulExit false: restart after a failure, but not after Quit.
	return plistDocument(`  <key>Label</key>
  <string>` + bundleID + `</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + xmlText(in.exe()) + `</string>
    <string>-config</string>
    <string>` + xmlText(in.cfgPath) + `</string>
    <string>serve</string>
  </array>
` + env + `  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>` + xmlText(in.logFile()) + `</string>
  <key>StandardErrorPath</key>
  <string>` + xmlText(in.logFile()) + `</string>
`)
}

func infoPlist(version string) []byte {
	var b strings.Builder
	for _, kv := range [][2]string{
		{"CFBundleIdentifier", bundleID},
		{"CFBundleName", appName},
		{"CFBundleDisplayName", appName},
		{"CFBundleExecutable", appName},
		{"CFBundleIconFile", "AppIcon"},
		{"CFBundlePackageType", "APPL"},
		{"CFBundleInfoDictionaryVersion", "6.0"},
		{"CFBundleShortVersionString", strings.TrimPrefix(version, "v")},
		{"CFBundleVersion", strings.TrimPrefix(version, "v")},
	} {
		fmt.Fprintf(&b, "  <key>%s</key>\n  <string>%s</string>\n", kv[0], xmlText(kv[1]))
	}
	// No Dock icon: the app lives in the menu bar.
	b.WriteString("  <key>LSUIElement</key>\n  <true/>\n")
	return plistDocument(b.String())
}

func plistDocument(dict string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
` + dict + `</dict>
</plist>
`)
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// uninstall removes what install added, keeping the configuration and the
// audit log. Everything is attempted; problems are reported as warnings.
func (in *installer) uninstall(ctx context.Context) error {
	if err := in.checkOurs(in.app()); err != nil {
		return err
	}
	_, _ = in.run(ctx, "launchctl", "bootout", in.service())

	// Revoke the token with the installed binary, which owns the Keychain item.
	_, exeErr := os.Stat(in.exe())
	if cfg, err := config.Load(in.cfgPath); err == nil {
		if exeErr == nil {
			if out, err := in.run(ctx, in.exe(), "-config", in.cfgPath, "logout"); err != nil {
				in.printf("Token not revoked: %s\n", bytes.TrimSpace(out))
			}
		}
		fragment := sshconfig.Path(cfg)
		removed, err := sshconfig.Remove(sshconfig.UserConfigPath(), fragment)
		switch {
		case err != nil:
			in.printf("warning: ~/.ssh/config: %v\n", err)
		case removed:
			in.printf("Removed the Include from ~/.ssh/config.\n")
		}
		if sshconfig.Installed(sshconfig.UserConfigPath(), fragment) {
			in.printf("~/.ssh/config still includes %s; remove that line yourself.\n", fragment)
		}
	}

	var errs []error
	if in.ownsLink() {
		errs = append(errs, os.Remove(in.link()))
	}
	if err := os.Remove(in.plist()); !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if _, err := in.removeApp(ctx, in.global); err != nil {
		in.printf("warning: removing %s: %v\n", in.app(), err)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	in.printf("Uninstalled. Kept %s and the audit log.\n", in.cfgPath)
	return nil
}

// openedAsApp reports whether the app was opened from Finder or Spotlight:
// no arguments, no terminal, and a binary inside a bundle.
func openedAsApp(args []string, exe string, terminal bool) bool {
	if len(args) > 0 && !(len(args) == 1 && strings.HasPrefix(args[0], "-psn_")) {
		return false
	}
	return !terminal && strings.HasSuffix(filepath.Dir(exe), ".app/Contents/MacOS")
}

// opened handles the app being opened from Finder. An installed copy starts
// the agent; any other, such as a download, offers to install itself.
func (in *installer) opened(ctx context.Context, ask func(ctx context.Context, headline, summary, ok, cancel string) (bool, error)) error {
	installed := in.source == in.exeAt(false) || in.source == in.exeAt(true)
	if _, err := os.Stat(in.plist()); installed && err == nil {
		return in.kickstart(ctx)
	}
	verb := "Install"
	if !installed && (in.ours(in.appAt(false)) || in.ours(in.appAt(true))) {
		verb = "Update"
	}
	ok, err := ask(ctx, verb+" "+appName+"?",
		"It may ask where to install, how to log in to Vault, and for an administrator's password.",
		verb, "Cancel")
	if err != nil || !ok {
		return err
	}
	return in.installInDialogs(ctx, in.newDialogs())
}

// installInDialogs is 'install' for an app opened from Finder.
func (in *installer) installInDialogs(ctx context.Context, d dialogs) error {
	u := newDialogUI(ctx, d)
	in.gui, in.out = d, u.text
	in.confirm = func(question string) (bool, error) { return u.confirm(question, false) }
	if err := in.chooseLocation(u); err != nil {
		return err
	}
	if err := in.install(ctx); err != nil {
		return err
	}
	return u.done()
}

// kickstart starts the installed LaunchAgent, loading it first if needed.
// It does nothing to one that is already running.
func (in *installer) kickstart(ctx context.Context) error {
	if _, err := in.run(ctx, "launchctl", "kickstart", in.service()); err == nil {
		return nil
	}
	_, _ = in.run(ctx, "launchctl", "bootstrap", in.domain(), in.plist())
	if out, err := in.run(ctx, "launchctl", "kickstart", in.service()); err != nil {
		return fmt.Errorf("starting the agent: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}
