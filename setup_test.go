package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/sshconfig"
	"github.com/akrauza/vault-ssh-agent/internal/tokenstore"
)

// fakeSetupVault serves AppRole login and discovery for a token holding
// ops-policy: it may sign app_centos, svc_deploy and the
// multi-user "anyone" role, but not app_ubuntu.
func fakeSetupVault(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		reply := func(v any) { json.NewEncoder(w).Encode(v) }
		if path != "auth/approle/login" && r.Header.Get("X-Vault-Token") != "s.agent" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		switch path {
		case "auth/approle/login":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["role_id"] != "rid" || body["secret_id"] != "sid" {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"errors":["invalid role or secret ID"]}`))
				return
			}
			logins++
			reply(map[string]any{"auth": map[string]any{"client_token": "s.agent", "lease_duration": 3600, "renewable": true}})
		case "auth/token/lookup-self":
			reply(map[string]any{"data": map[string]any{"ttl": 3600, "display_name": "approle", "policies": []string{"ops-policy"}}})
		case "sys/internal/ui/mounts":
			reply(map[string]any{"data": map[string]any{"secret": map[string]any{"ssh-client-signer/": map[string]any{"type": "ssh"}}}})
		case "ssh-client-signer/roles":
			reply(map[string]any{"data": map[string]any{"keys": []string{"anyone", "app_centos", "app_ubuntu", "svc_deploy"}}})
		case "ssh-client-signer/roles/app_centos":
			reply(map[string]any{"data": map[string]any{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "centos"}})
		case "ssh-client-signer/roles/svc_deploy":
			reply(map[string]any{"data": map[string]any{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "svc-deploy"}})
		case "ssh-client-signer/roles/anyone":
			reply(map[string]any{"data": map[string]any{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "*"}})
		case "sys/capabilities-self":
			var body struct{ Path string }
			json.NewDecoder(r.Body).Decode(&body)
			caps := []string{"deny"}
			if body.Path != "ssh-client-signer/sign/app_ubuntu" {
				caps = []string{"create", "update"}
			}
			reply(map[string]any{"capabilities": caps})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &logins
}

// setupEnv isolates HOME and the token store, and writes the AppRole
// secret_id where setup offers to look for it by default.
func setupEnv(t *testing.T) (cfgPath string, store *tokenstore.Memory) {
	t.Helper()
	store = &tokenstore.Memory{}
	origValidate := sshconfig.Validate
	sshconfig.Validate = func(string) error { return nil }
	t.Cleanup(func() { sshconfig.Validate = origValidate })
	orig := newStore
	newStore = func(string) (tokenstore.Store, error) { return store, nil }
	t.Cleanup(func() { newStore = orig })

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VAULT_SSH_AGENT_HOME", "")
	t.Setenv("VAULT_ADDR", "")
	os.MkdirAll(filepath.Join(home, ".vault-ssh-agent"), 0o700)
	os.WriteFile(filepath.Join(home, ".vault-ssh-agent", "secret-id"), []byte("sid\n"), 0o600)
	return config.DefaultPath(), store
}

// script runs setup with scripted answers, one per line.
func script(t *testing.T, cfgPath string, answers ...string) (string, error) {
	t.Helper()
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	o := setupFlags(fs)
	var out bytes.Buffer
	u := &ui{r: newLineReader(strings.NewReader(strings.Join(answers, "\n") + "\n")), w: &out, fd: -1}
	err := setupWith(context.Background(), cfgPath, o, u)
	return out.String(), err
}

func TestSetupInteractive(t *testing.T) {
	srv, logins := fakeSetupVault(t)
	cfgPath, store := setupEnv(t)
	if !strings.HasSuffix(cfgPath, "/.vault-ssh-agent/config.yaml") {
		t.Fatalf("config path = %q", cfgPath)
	}

	out, err := script(t, cfgPath,
		srv.URL,       // Vault address
		"",            // CA certificate: system trust store
		"5",           // auth method menu: approle
		"",            // auth mount [approle]
		"rid",         // role_id
		"",            // secret_id file [~/.vault-ssh-agent/secret-id]
		"",            // SSH mounts: all visible
		"y",           // enable app_centos
		"n",           // decline svc_deploy
		"deploy, ops", // principals for the multi-user role
		"",            // write? [Y/n]
		"",            // add the Include to ~/.ssh/config? [Y/n]
	)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("transcript:\n%s", out)
	if *logins != 1 || store.Token != "s.agent" {
		t.Fatalf("logins=%d token=%q", *logins, store.Token)
	}
	for _, want := range []string{"* 1) oidc", "5) approle", "app_ubuntu: no permission to sign", "Declined (not offered again): ssh-client-signer/svc_deploy"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
	if got := strings.Join(sortedNames(cfg), ","); got != "anyone,app_centos" {
		t.Errorf("profiles = %s", got)
	}
	if p := cfg.Profiles["anyone"]; strings.Join(p.Principals, ",") != "deploy,ops" {
		t.Errorf("anyone = %+v", p)
	}
	if !slices.Equal(cfg.Discover.Exclude, []string{"ssh-client-signer/svc_deploy"}) {
		t.Errorf("exclude = %v", cfg.Discover.Exclude)
	}
	if cfg.Vault.Auth.Method != "approle" || cfg.Vault.Auth.RoleID != "rid" {
		t.Errorf("auth = %+v", cfg.Vault.Auth)
	}
	userCfg, _ := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".ssh", "config"))
	if !strings.HasPrefix(string(userCfg), "# Added by vault-ssh-agent") || !strings.Contains(string(userCfg), "Include ~/.vault-ssh-agent/ssh_config") {
		t.Errorf("~/.ssh/config should include the fragment:\n%s", userCfg)
	}
	if fi, _ := os.Stat(filepath.Dir(cfgPath)); fi.Mode().Perm() != 0o700 {
		t.Errorf("config dir mode = %v", fi.Mode().Perm())
	}

	// Re-run accepting every default: answers are remembered, the token is
	// reused, and the declined role stays declined.
	out, err = script(t, cfgPath, "", "", "", "", "", "", "", "", "", "", "", "")
	if err != nil {
		t.Fatalf("re-run: %v\n%s", err, out)
	}
	if *logins != 1 {
		t.Errorf("re-run should reuse the stored token; logins=%d", *logins)
	}
	if !strings.Contains(out, "Enable ssh-client-signer/sign/svc_deploy (log in as svc-deploy)? [y/N]") {
		t.Errorf("declined role should default to no:\n%s", out)
	}
	cfg2, _ := config.Load(cfgPath)
	if strings.Join(sortedNames(cfg2), ",") != "anyone,app_centos" || len(cfg2.Discover.Exclude) != 1 {
		t.Errorf("re-run changed the config: %v exclude=%v", sortedNames(cfg2), cfg2.Discover.Exclude)
	}
}

func TestSetupNonInteractiveKeepsEdits(t *testing.T) {
	srv, logins := fakeSetupVault(t)
	cfgPath, _ := setupEnv(t)
	os.WriteFile(cfgPath, []byte(`vault:
  address: `+srv.URL+`
  auth:
    method: approle
    role_id: rid
    secret_id_file: ~/.vault-ssh-agent/secret-id
`), 0o600)

	if err := runSetup(context.Background(), cfgPath, []string{"-yes"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// -yes enables every usable role; the multi-user role needs an answer,
	// so it is skipped.
	if got := strings.Join(sortedNames(cfg), ","); got != "app_centos,svc_deploy" {
		t.Fatalf("profiles = %s", got)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".ssh", "config")); err == nil {
		t.Error("-yes must never edit ~/.ssh/config")
	}
	written, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(written), os.Getenv("HOME")) {
		t.Errorf("machine-specific paths leaked into the file:\n%s", written)
	}

	edited := strings.Replace(string(written), "principals:\n      - centos", "principals:\n      - centos\n    ttl: 5m0s", 1)
	if edited == string(written) {
		t.Fatalf("could not apply edit to:\n%s", written)
	}
	os.WriteFile(cfgPath, []byte(edited), 0o600)
	if err := runSetup(context.Background(), cfgPath, []string{"-yes"}); err != nil {
		t.Fatal(err)
	}
	if *logins != 1 {
		t.Errorf("logins=%d", *logins)
	}
	cfg, _ = config.Load(cfgPath)
	if time.Duration(cfg.Profiles["app_centos"].TTL) != 5*time.Minute {
		t.Errorf("local edit lost on re-run: %+v", cfg.Profiles["app_centos"])
	}
	if _, err := os.Stat(cfgPath + ".bak"); err != nil {
		t.Errorf("previous config should be backed up: %v", err)
	}
}

func TestSetupYesNeedsAddress(t *testing.T) {
	cfgPath, _ := setupEnv(t)
	err := runSetup(context.Background(), cfgPath, []string{"-yes"})
	if err == nil || !strings.Contains(err.Error(), "vault address is required") {
		t.Fatalf("err = %v", err)
	}
}

func sortedNames(c *config.Config) []string {
	var names []string
	for _, p := range c.SortedProfiles() {
		names = append(names, p.Name)
	}
	return names
}
