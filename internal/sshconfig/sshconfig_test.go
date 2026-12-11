package sshconfig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akrauza/vault-ssh-agent/internal/config"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VAULT_SSH_AGENT_HOME", "")
	c, err := config.Parse([]byte(`vault: {address: https://v}
profiles:
  app_ubuntu: {mount: ssh-client-signer, principals: [ubuntu]}
  deploy: {mount: ssh-client-signer, principals: [svc-deploy]}
  self: {mount: ssh-client-signer}
`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGenerate(t *testing.T) {
	c := testConfig(t)
	got := string(Generate(c))
	for _, want := range []string{
		"\nMatch user svc-deploy,ubuntu\n",
		"    IdentityAgent ~/.vault-ssh-agent/users/%r.sock\n",
		"#       ForwardAgent ~/.vault-ssh-agent/forward.sock\n",
		"#   svc-deploy, ubuntu\n",
		"#   Include ~/.vault-ssh-agent/ssh_config",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// Nothing may forward the agent or run a shell without the person's say.
	for _, line := range strings.Split(got, "\n") {
		if l := strings.TrimSpace(line); !strings.HasPrefix(l, "#") && (strings.HasPrefix(l, "ForwardAgent") || strings.HasPrefix(l, "Match exec")) {
			t.Errorf("unsafe directive %q", l)
		}
	}
	off := false
	c.Confirm = &off
	if strings.Contains(string(Generate(c)), "ForwardAgent") {
		t.Error("suggests forwarding although nothing would prompt")
	}
	if strings.Contains(got, os.Getenv("HOME")) {
		t.Errorf("absolute home path leaked:\n%s", got)
	}
}

func TestInstall(t *testing.T) {
	c := testConfig(t)
	Validate = func(string) error { return nil }
	t.Cleanup(func() { Validate = validateSSH })

	frag, err := Write(c)
	if err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(os.Getenv("HOME"), ".ssh", "config")
	os.MkdirAll(filepath.Dir(user), 0o700)
	original := "Host workstation-01\n    User me\n"
	os.WriteFile(user, []byte(original), 0o640)

	if Installed(user, frag) {
		t.Fatal("not installed yet")
	}
	if err := Install(user, frag); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(user)
	if !strings.HasPrefix(string(got), "# Added by vault-ssh-agent") ||
		!strings.Contains(string(got), "\nInclude ~/.vault-ssh-agent/ssh_config\n\nHost workstation-01\n") {
		t.Errorf("Include must come first, before any Host block:\n%s", got)
	}
	if fi, _ := os.Stat(user); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode changed to %v", fi.Mode().Perm())
	}
	if bak, _ := os.ReadFile(user + ".vault-ssh-agent.bak"); string(bak) != original {
		t.Errorf("backup = %q", bak)
	}
	if !Installed(user, frag) {
		t.Error("should report installed")
	}
	// Idempotent.
	if err := Install(user, frag); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(user)
	if strings.Count(string(again), "Include ") != 1 {
		t.Errorf("Include added twice:\n%s", again)
	}
}

func TestInstallRestoresOnInvalid(t *testing.T) {
	c := testConfig(t)
	Validate = func(string) error { return errors.New("line 2: Bad configuration option") }
	t.Cleanup(func() { Validate = validateSSH })

	frag, _ := Write(c)
	user := filepath.Join(os.Getenv("HOME"), ".ssh", "config")
	os.MkdirAll(filepath.Dir(user), 0o700)
	os.WriteFile(user, []byte("Host x\n"), 0o600)

	err := Install(user, frag)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(user); string(got) != "Host x\n" {
		t.Errorf("original not restored: %q", got)
	}

	// No existing file: a failed install leaves none behind.
	os.Remove(user)
	Install(user, frag)
	if _, err := os.Stat(user); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed install created %s", user)
	}
}

func TestInstalledRecognisesAbsolutePath(t *testing.T) {
	c := testConfig(t)
	frag := Path(c)
	user := filepath.Join(t.TempDir(), "config")
	os.WriteFile(user, []byte("Include "+frag+"\n"), 0o600)
	if !Installed(user, frag) {
		t.Error("absolute Include not recognised")
	}
}

func TestRemove(t *testing.T) {
	c := testConfig(t)
	defer func(v func(string) error) { Validate = v }(Validate)
	Validate = func(string) error { return nil }
	user := filepath.Join(t.TempDir(), "config")
	original := "Host a\n    User b\n"
	if err := os.WriteFile(user, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(user, Path(c)); err != nil {
		t.Fatal(err)
	}
	if removed, err := Remove(user, Path(c)); err != nil || !removed {
		t.Fatal(removed, err)
	}
	if got, _ := os.ReadFile(user); string(got) != original {
		t.Errorf("got %q", got)
	}
	// An Include the person wrote is theirs.
	own := IncludeLine(Path(c)) + "\n" + original
	os.WriteFile(user, []byte(own), 0o600)
	if removed, err := Remove(user, Path(c)); err != nil || removed {
		t.Fatal(removed, err)
	}
}
