package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/akrauza/vault-ssh-agent/internal/prompt"
)

type fakeRun struct {
	calls     []string
	signature string // what 'codesign -dv' reports
}

func testInstaller(t *testing.T) (*installer, *fakeRun, *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VAULT_SSH_AGENT_HOME", "")
	t.Setenv("SSH_AUTH_SOCK", "")
	source := filepath.Join(home, "download")
	if err := os.WriteFile(source, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeRun{signature: "Signature=adhoc"}
	var out bytes.Buffer
	in := &installer{
		home: home, source: source, uid: 501, out: &out,
		system:  filepath.Join(home, "SystemApplications"),
		cfgPath: filepath.Join(home, ".vault-ssh-agent", "config.yaml"),
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return []byte(f.signature), nil
		},
	}
	in.confirm = func(string) (bool, error) { return true, nil }
	in.attached = func(_ context.Context, name string, args ...string) error {
		f.calls = append(f.calls, name+" "+strings.Join(args, " "))
		if name != "/usr/bin/sudo" {
			return nil
		}
		// Stand in for the commands run as root.
		switch last := args[len(args)-1]; args[0] {
		case "/bin/rm":
			return os.RemoveAll(last)
		case "/usr/bin/ditto":
			return os.CopyFS(last, os.DirFS(args[1]))
		case "/bin/mv":
			return os.Rename(args[1], last)
		}
		return nil
	}
	return in, f, &out
}

func (f *fakeRun) has(substr string) bool {
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, substr) })
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallAndUninstall(t *testing.T) {
	in, f, _ := testInstaller(t)
	ctx := context.Background()
	if err := in.install(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(t, in.exe()); got != "binary" {
		t.Errorf("executable = %q", got)
	}
	info := read(t, filepath.Join(in.app(), "Contents", "Info.plist"))
	for _, want := range []string{"<string>com.krauza.apps.vault-ssh-agent</string>", "<string>Vault SSH Agent</string>", "<key>LSUIElement</key>"} {
		if !strings.Contains(info, want) {
			t.Errorf("Info.plist lacks %q", want)
		}
	}
	if read(t, filepath.Join(in.app(), "Contents", "Resources", "AppIcon.icns"))[:4] != "icns" {
		t.Error("icon is not an icns file")
	}
	plist := read(t, in.plist())
	for _, want := range []string{"<string>" + in.exe() + "</string>", "<string>serve</string>", "<key>SuccessfulExit</key>"} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchAgent lacks %q", want)
		}
	}
	if !in.ownsLink() {
		t.Error("command not linked")
	}
	for _, want := range []string{"codesign --force", "setup -from-install", "launchctl bootstrap gui/501 " + in.plist()} {
		if !f.has(want) {
			t.Errorf("no call containing %q in %q", want, f.calls)
		}
	}

	// Running it again, from the installed copy, replaces the app.
	in.source = in.exe()
	if err := in.install(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(t, in.exe()); got != "binary" {
		t.Errorf("executable after reinstall = %q", got)
	}
	left, _ := filepath.Glob(filepath.Join(in.home, "Applications", ".vault*"))
	if len(left) != 0 {
		t.Errorf("staging left behind: %v", left)
	}

	if err := in.uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{in.app(), in.link(), in.plist()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still there", p)
		}
	}
}

func TestInstallGlobalAndBack(t *testing.T) {
	in, f, _ := testInstaller(t)
	ctx := context.Background()
	install := func(global bool) {
		t.Helper()
		in.global = global
		if err := in.install(ctx); err != nil {
			t.Fatal(err)
		}
		if got := read(t, in.exeAt(global)); got != "binary" {
			t.Errorf("executable = %q", got)
		}
		if _, err := os.Stat(in.appAt(!global)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("global=%t: other copy still there", global)
		}
		if target, _ := os.Readlink(in.link()); target != in.exeAt(global) {
			t.Errorf("global=%t: command points at %s", global, target)
		}
		if !strings.Contains(read(t, in.plist()), "<string>"+in.exeAt(global)+"</string>") {
			t.Errorf("global=%t: LaunchAgent runs the wrong copy", global)
		}
	}
	install(false)
	if f.has("sudo") {
		t.Error("a per-user install used sudo")
	}
	in.source = in.exe()
	install(true)
	if !f.has("sudo /usr/sbin/chown -R root:wheel") {
		t.Errorf("shared copy not handed to root: %q", f.calls)
	}
	in.source = in.exe()
	if !in.installedGlobally() {
		t.Error("global install not detected")
	}

	// A second user runs the shared copy: it isn't rewritten.
	f.calls = nil
	install(true)
	if f.has("codesign") {
		t.Error("rebuilt the app it was run from")
	}
	if f.has("sudo") {
		t.Error("asked for a password to use the shared copy")
	}
	install(false)
}

func TestChooseLocation(t *testing.T) {
	in, _, _ := testInstaller(t)
	for _, c := range []struct {
		answer      string
		start, want bool
	}{
		{"\n", false, false}, {"\n", true, true}, {"2\n", false, true}, {"user\n", true, false},
	} {
		in.global = c.start
		u := &ui{r: newLineReader(strings.NewReader(c.answer)), w: io.Discard, fd: -1}
		if err := in.chooseLocation(u); err != nil || in.global != c.want {
			t.Errorf("answer %q from global=%t: global=%t, %v", c.answer, c.start, in.global, err)
		}
	}
}

func TestInstallRefusedSudoKeepsAgent(t *testing.T) {
	in, f, _ := testInstaller(t)
	in.global = true
	in.attached = func(context.Context, string, ...string) error { return errors.New("not in sudoers") }
	if err := in.install(context.Background()); err == nil {
		t.Fatal("installed without sudo")
	}
	if f.has("bootout") {
		t.Error("stopped the agent before finding it couldn't install")
	}
}

func TestMovingKeepsSharedAppUnlessConfirmed(t *testing.T) {
	in, _, out := testInstaller(t)
	ctx := context.Background()
	in.global = true
	if err := in.install(ctx); err != nil {
		t.Fatal(err)
	}
	in.confirm = func(string) (bool, error) { return false, nil }
	in.global = false
	out.Reset()
	if err := in.install(ctx); err != nil {
		t.Fatal(err)
	}
	if !in.ours(in.appAt(true)) || strings.Contains(out.String(), "Removed ") {
		t.Errorf("output: %s", out)
	}
}

func TestSharedAppKeptUnlessConfirmed(t *testing.T) {
	in, _, out := testInstaller(t)
	in.global = true
	ctx := context.Background()
	if err := in.install(ctx); err != nil {
		t.Fatal(err)
	}
	in.confirm = func(string) (bool, error) { return false, nil }
	if err := in.uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if !in.ours(in.app()) || !strings.Contains(out.String(), "Kept ") {
		t.Error("removed the shared app without a yes")
	}
}

func TestInstallRefusesBareSignedBinary(t *testing.T) {
	in, f, _ := testInstaller(t)
	f.signature = "Authority=Developer ID Application: Example"
	err := in.install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "tar.gz") {
		t.Fatalf("err = %v", err)
	}
	if f.has("bootout") || f.has("codesign --force") {
		t.Errorf("changed something before refusing: %q", f.calls)
	}
}

func TestInstallCopiesSignedApp(t *testing.T) {
	in, f, _ := testInstaller(t)
	f.signature = "Authority=Developer ID Application: Example"
	app := filepath.Join(in.home, "download", "Vault SSH Agent.app")
	os.Remove(filepath.Join(in.home, "download"))
	if err := writeBundle(app, os.Args[0]); err != nil {
		t.Fatal(err)
	}
	seal := filepath.Join("Contents", "_CodeSignature", "CodeResources")
	os.MkdirAll(filepath.Join(app, filepath.Dir(seal)), 0o755)
	os.WriteFile(filepath.Join(app, seal), []byte("seal"), 0o644)
	in.source = filepath.Join(app, "Contents", "MacOS", "Vault SSH Agent")

	if err := in.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(in.app(), seal)) != "seal" {
		t.Error("signature not copied")
	}
	if fi, err := os.Stat(in.exe()); err != nil || fi.Mode()&0o100 == 0 {
		t.Error("program not executable", err)
	}
	if f.has("codesign --force") {
		t.Error("re-signed a signed app")
	}
}

func TestInstallBadSignatureChangesNothing(t *testing.T) {
	in, f, _ := testInstaller(t)
	ctx := context.Background()
	if err := in.install(ctx); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(in.source, []byte("broken"), 0o755)
	f.calls = nil
	run := in.run
	in.run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "--verify" {
			return []byte("damaged"), errors.New("exit status 1")
		}
		return run(ctx, name, args...)
	}
	if err := in.install(ctx); err == nil {
		t.Fatal("installed an app that doesn't verify")
	}
	if read(t, in.exe()) != "binary" || f.has("bootout") {
		t.Error("touched the working install")
	}
}

func TestInstallLeavesOthersAlone(t *testing.T) {
	in, _, out := testInstaller(t)
	os.MkdirAll(filepath.Dir(in.link()), 0o755)
	os.WriteFile(in.link(), []byte("mine"), 0o755)
	if err := in.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if read(t, in.link()) != "mine" || !strings.Contains(out.String(), "leaving it alone") {
		t.Error("overwrote an existing command")
	}

	other, _, _ := testInstaller(t)
	os.MkdirAll(filepath.Join(other.app(), "Contents"), 0o755)
	if err := other.install(context.Background()); err == nil {
		t.Error("replaced an app it didn't make")
	}
	if err := other.uninstall(context.Background()); err == nil {
		t.Error("removed an app it didn't make")
	}
}

func TestUpstreamSocket(t *testing.T) {
	in, _, _ := testInstaller(t)
	in.out = io.Discard
	for sock, want := range map[string]string{
		"/private/tmp/com.apple.launchd.x/Listeners":          "",
		filepath.Join(in.home, ".vault-ssh-agent/agent.sock"): "",
		"/run/other/agent&1.sock":                             "/run/other/agent&1.sock",
	} {
		t.Setenv("SSH_AUTH_SOCK", sock)
		if got := in.upstreamSocket(); got != want {
			t.Errorf("%s: got %q", sock, got)
		}
	}
	// A later install from a shell without it keeps the recorded one.
	t.Setenv("SSH_AUTH_SOCK", "/run/other/agent&1.sock")
	os.MkdirAll(filepath.Dir(in.plist()), 0o755)
	os.WriteFile(in.plist(), in.launchAgent(), 0o644)
	t.Setenv("SSH_AUTH_SOCK", "")
	if got := in.upstreamSocket(); got != "/run/other/agent&1.sock" {
		t.Errorf("recorded socket = %q", got)
	}
}

// fakeDialogs answers every question with its default, and records it.
type fakeDialogs struct {
	asked  []string
	admin  []string
	cancel string // a question containing this is cancelled
}

func (f *fakeDialogs) see(message string) error {
	f.asked = append(f.asked, message)
	if f.cancel != "" && strings.Contains(message, f.cancel) {
		return prompt.ErrCancelled
	}
	return nil
}

func (f *fakeDialogs) Choose(_ context.Context, m string, _ []string, def int) (int, error) {
	return def, f.see(m)
}
func (f *fakeDialogs) Confirm(_ context.Context, m string, def bool) (bool, error) {
	return def, f.see(m)
}
func (f *fakeDialogs) Text(_ context.Context, m, def string, _ bool) (string, error) {
	return def, f.see(m)
}
func (f *fakeDialogs) Info(_ context.Context, m string) error { return f.see(m) }
func (f *fakeDialogs) Admin(_ context.Context, m, command string) error {
	f.admin = append(f.admin, command)
	return f.see(m)
}

func TestOpened(t *testing.T) {
	in, f, _ := testInstaller(t)
	d := &fakeDialogs{}
	in.newDialogs = func() dialogs { return d }
	ctx := context.Background()
	var headline string
	answer := func(ok bool) func(context.Context, string, string, string, string) (bool, error) {
		return func(_ context.Context, h, _, _, _ string) (bool, error) {
			headline = h
			return ok, nil
		}
	}

	if err := in.opened(ctx, answer(false)); err != nil || len(d.asked) != 0 || headline != "Install Vault SSH Agent?" {
		t.Fatal(err, d.asked, headline)
	}
	if err := in.opened(ctx, answer(true)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d.asked[0], "Install for") || !f.has("setup -from-install -gui") {
		t.Errorf("asked %q, ran %q", d.asked, f.calls)
	}
	if last := d.asked[len(d.asked)-1]; !strings.Contains(last, "is running") {
		t.Errorf("last window: %q", last)
	}

	// Once installed, opening the app only starts the agent.
	in.source, headline, f.calls = in.exe(), "", nil
	if err := in.opened(ctx, answer(true)); err != nil || headline != "" || !f.has("launchctl kickstart") {
		t.Error(err, headline, f.calls)
	}
}

func TestInstallInDialogsForEveryone(t *testing.T) {
	in, f, _ := testInstaller(t)
	d := &fakeDialogs{}
	in.global = true
	in.source = filepath.Join(in.home, "it's here")
	os.WriteFile(in.source, []byte("binary"), 0o755)
	if err := in.installInDialogs(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	// One password window for every step, and no sudo without a terminal.
	if len(d.admin) != 1 || f.has("sudo") || !strings.Contains(d.admin[0], "'/usr/sbin/chown' '-R' 'root:wheel'") {
		t.Errorf("admin %q, calls %q", d.admin, f.calls)
	}
	if got := shellQuote("it's"); got != `'it'\''s'` {
		t.Errorf("quoted %s", got)
	}
}

func TestInstallInDialogsCancelled(t *testing.T) {
	in, f, _ := testInstaller(t)
	err := in.installInDialogs(context.Background(), &fakeDialogs{cancel: "Install for"})
	if !errors.Is(err, prompt.ErrCancelled) || f.has("bootout") {
		t.Error(err, f.calls)
	}
}

func TestDialogQuestions(t *testing.T) {
	d := &fakeDialogs{}
	u := newDialogUI(context.Background(), d)
	u.section("Vault")
	u.printf("some context\n")
	if got, err := u.ask("Vault address", "https://v"); err != nil || got != "https://v" {
		t.Fatal(got, err)
	}
	if got, err := u.choose("Auth method", []choice{{"a", "first"}, {"b", "second"}}, "b"); err != nil || got != "b" {
		t.Fatal(got, err)
	}
	if !strings.Contains(d.asked[0], "some context\n\nVault address") || d.asked[1] != "Auth method" {
		t.Errorf("windows: %q", d.asked)
	}
}

func TestOpenedAsApp(t *testing.T) {
	inApp := "/Users/x/Applications/Vault SSH Agent.app/Contents/MacOS/Vault SSH Agent"
	if !openedAsApp(nil, inApp, false) || !openedAsApp([]string{"-psn_0_1"}, inApp, false) {
		t.Error("Finder launch not recognised")
	}
	if openedAsApp(nil, inApp, true) || openedAsApp([]string{"serve"}, inApp, false) || openedAsApp(nil, "/usr/local/bin/vault-ssh-agent", false) {
		t.Error("command line taken for a Finder launch")
	}
}
