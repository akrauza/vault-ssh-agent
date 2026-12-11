package discover

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"

	"github.com/akrauza/vault-ssh-agent/internal/config"
)

// fakeVault mirrors a typical ssh-client-signer setup, plus a
// templated per-person role, an OTP role and a mount the token can't list.
func fakeVault(t *testing.T, signable map[string]bool) *api.Client {
	t.Helper()
	roles := map[string]map[string]any{
		"app_ubuntu": {"key_type": "ca", "allow_user_certificates": true, "allowed_users": "ubuntu", "allowed_users_template": false, "default_user": "ubuntu"},
		"app_centos": {"key_type": "ca", "allow_user_certificates": true, "allowed_users": "centos", "allowed_users_template": false, "default_user": "centos"},
		"svc_deploy": {"key_type": "ca", "allow_user_certificates": true, "allowed_users": "svc-deploy", "default_user": "svc-deploy"},
		"self": {"key_type": "ca", "allow_user_certificates": true, "allowed_users": "{{identity.entity.name}}", "allowed_users_template": true,
			"default_user": "{{identity.entity.name}}", "default_user_template": true},
		"anyone":  {"key_type": "ca", "allow_user_certificates": true, "allowed_users": "*", "default_user": ""},
		"rsaonly": {"key_type": "ca", "allow_user_certificates": true, "allowed_users": "deploy", "allowed_user_key_lengths": map[string]any{"rsa": []int{3072}}},
		"otp":     {"key_type": "otp", "allowed_users": "x"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		reply := func(v any) { json.NewEncoder(w).Encode(v) }
		switch {
		case path == "sys/internal/ui/mounts":
			reply(map[string]any{"data": map[string]any{"secret": map[string]any{
				"ssh-client-signer/": map[string]any{"type": "ssh"},
				"locked/":            map[string]any{"type": "ssh"},
				"kv/":                map[string]any{"type": "kv"},
			}}})
		case path == "ssh-client-signer/roles" && r.URL.Query().Get("list") == "true":
			keys := []string{}
			for k := range roles {
				keys = append(keys, k)
			}
			reply(map[string]any{"data": map[string]any{"keys": keys}})
		case path == "locked/roles":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"errors":["permission denied"]}`)
		case strings.HasPrefix(path, "ssh-client-signer/roles/"):
			reply(map[string]any{"data": roles[strings.TrimPrefix(path, "ssh-client-signer/roles/")]})
		case path == "sys/capabilities-self":
			// Vault accepts "path" (what the api client sends) or "paths".
			var body struct {
				Path  string
				Paths []string
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.Path == "" && len(body.Paths) > 0 {
				body.Path = body.Paths[0]
			}
			caps := []string{"deny"}
			if signable[strings.TrimPrefix(body.Path, "ssh-client-signer/sign/")] {
				caps = []string{"update"}
			}
			reply(map[string]any{"capabilities": caps, body.Path: caps})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := api.NewClient(&api.Config{Address: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetToken("s.test")
	return c
}

func byName(res *Result) map[string]Role {
	m := map[string]Role{}
	for _, r := range res.Roles {
		m[r.Name] = r
	}
	return m
}

func TestDiscoverInfraUser(t *testing.T) {
	// ops-policy grants app_centos and svc_deploy only.
	c := fakeVault(t, map[string]bool{"app_centos": true, "svc_deploy": true, "self": true, "anyone": true, "rsaonly": true, "otp": true})
	res, err := Run(context.Background(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Mounts, ",") != "locked,ssh-client-signer" {
		t.Errorf("mounts = %v; only ssh mounts should be found", res.Mounts)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "locked") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	roles := byName(res)

	if roles["app_ubuntu"].Profile != nil || roles["app_ubuntu"].Skipped != "no permission to sign" {
		t.Errorf("app_ubuntu: %+v", roles["app_ubuntu"])
	}
	if p := roles["app_centos"].Profile; p == nil || strings.Join(p.Principals, ",") != "centos" || p.KeyType != "ed25519" {
		t.Errorf("app_centos: %+v", roles["app_centos"])
	}
	if p := roles["self"].Profile; p == nil || p.Principals != nil || !strings.Contains(roles["self"].Principal, "templated") {
		t.Errorf("self should defer to the templated default_user: %+v", roles["self"])
	}
	if roles["anyone"].Profile != nil || !roles["anyone"].NeedsPrincipals {
		t.Errorf("anyone: %+v", roles["anyone"])
	}
	if p := roles["rsaonly"].Profile; p == nil || p.KeyType != "rsa" {
		t.Errorf("rsaonly should pick rsa: %+v", roles["rsaonly"])
	}
	if roles["otp"].Profile != nil || !strings.Contains(roles["otp"].Skipped, "not a CA role") {
		t.Errorf("otp: %+v", roles["otp"])
	}
}

func TestMergeKeepsEditsAndRemovesRevoked(t *testing.T) {
	c := fakeVault(t, map[string]bool{"app_centos": true, "self": true})
	res, err := Run(context.Background(), c, []string{"ssh-client-signer"})
	if err != nil {
		t.Fatal(err)
	}
	existing := map[string]*config.Profile{
		// hand-edited: custom TTL and extensions must survive
		"centos": {Mount: "ssh-client-signer", Role: "app_centos", Principals: []string{"centos"}, TTL: config.Duration(600e9), Extensions: []string{"permit-pty"}},
		// no longer signable -> removed
		"app_ubuntu": {Mount: "ssh-client-signer", Role: "app_ubuntu", Principals: []string{"ubuntu"}},
		// on a mount that wasn't searched -> kept untouched
		"legacy": {Mount: "ssh-old", Role: "legacy", Principals: []string{"x"}},
	}
	merged, changes := Merge(existing, res, nil)

	if merged["centos"] != existing["centos"] {
		t.Error("existing profile for a usable role must be kept as written")
	}
	if _, ok := merged["app_ubuntu"]; ok {
		t.Error("profile for a role that can no longer be signed should be removed")
	}
	if merged["legacy"] == nil {
		t.Error("profile on an unsearched mount must be kept")
	}
	if p := merged["self"]; p == nil || p.KeyType != "" || p.Mount != "ssh-client-signer" {
		t.Errorf("new role should be added with defaults left out: %+v", p)
	}
	if _, dup := merged["app_centos"]; dup {
		t.Error("an already-configured role must not be added twice")
	}

	actions := map[string]string{}
	for _, ch := range changes {
		actions[ch.Name] = ch.Action
	}
	want := map[string]string{"centos": "kept", "app_ubuntu": "removed", "legacy": "kept", "self": "added"}
	for k, v := range want {
		if actions[k] != v {
			t.Errorf("%s: action %q, want %q (all: %v)", k, actions[k], v, actions)
		}
	}
}

func TestMergeExclusionsAndExplicitPrincipals(t *testing.T) {
	c := fakeVault(t, map[string]bool{"app_centos": true, "self": true, "anyone": true})
	res, err := Run(context.Background(), c, []string{"ssh-client-signer"})
	if err != nil {
		t.Fatal(err)
	}
	if !byName(res)["anyone"].NeedsPrincipals {
		t.Fatal("anyone should need principals")
	}
	existing := map[string]*config.Profile{
		"anyone": {Mount: "ssh-client-signer", Role: "anyone", Principals: []string{"deploy"}},
	}
	merged, changes := Merge(existing, res, []string{"ssh-client-signer/self"})
	if merged["self"] != nil {
		t.Error("excluded role must not be added")
	}
	if merged["anyone"] == nil {
		t.Error("hand-written profile with principals for a multi-user role must be kept")
	}
	if merged["app_centos"] == nil {
		t.Error("non-excluded role should be added")
	}
	for _, ch := range changes {
		if ch.Name == "self" && ch.Action != "excluded" {
			t.Errorf("self action = %q", ch.Action)
		}
	}
}

func TestProfileNameCollisions(t *testing.T) {
	taken := func(n string) bool { return n == "deploy" }
	if got := ProfileName(Role{Mount: "ssh-prod", Name: "deploy"}, taken); got != "ssh-prod_deploy" {
		t.Errorf("collision: %q", got)
	}
	if got := ProfileName(Role{Mount: "ssh", Name: "agent"}, func(string) bool { return false }); got != "ssh_agent" {
		t.Errorf("reserved: %q", got)
	}
}

func TestInspectSkipsUnsafeNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(v any) { json.NewEncoder(w).Encode(v) }
		if r.URL.Path == "/v1/sys/capabilities-self" {
			reply(map[string]any{"data": map[string]any{"capabilities": []string{"update"}}, "capabilities": []string{"update"}})
			return
		}
		reply(map[string]any{"data": map[string]any{"key_type": "ca", "allow_user_certificates": true,
			"allowed_users": "x\nMatch all\n  ProxyCommand id"}})
	}))
	defer srv.Close()
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	c, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"evil_users", "bad name"} {
		if r := inspect(t.Context(), c, "ssh-client-signer", name); r.Profile != nil || r.Skipped == "" {
			t.Errorf("%q: profile %+v, skipped %q", name, r.Profile, r.Skipped)
		}
	}
}
