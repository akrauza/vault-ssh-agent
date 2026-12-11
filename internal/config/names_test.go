package config

import (
	"strconv"
	"strings"
	"testing"
)

func TestRejectsNamesThatCouldEscapeSSHConfig(t *testing.T) {
	bad := []string{"x\nMatch all\n  ProxyCommand id", "a b", "a,b", "*", "u?", "!x", "$HOME", "../agent", "-o", ".x", `a"b`, "a;b", ""}
	for _, v := range bad {
		if ValidName(v) {
			t.Errorf("ValidName(%q) = true", v)
		}
		q := strconv.Quote(v)
		for field, doc := range map[string]string{
			"principal": "p: {principals: [" + q + "]}",
			"role":      "p: {role: " + q + "}",
			"mount":     "p: {mount: " + q + "}",
		} {
			// An empty role or mount means "use the default".
			if v == "" && field != "principal" {
				continue
			}
			// Mounts may be nested and are never used as file names.
			if field == "mount" && (v == "a/b") {
				continue
			}
			_, err := Parse([]byte("vault: {address: https://v}\nprofiles:\n  " + doc + "\n"))
			if err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Errorf("%s %q accepted (err %v)", field, v, err)
			}
		}
	}
	for _, v := range []string{"ubuntu", "svc-deploy", "vault_gitlab-deploy", "j.doe@example.com", "a+b", "_x"} {
		if !ValidName(v) {
			t.Errorf("ValidName(%q) = false", v)
		}
	}
	for _, doc := range []string{
		"vault: {address: https://v}\nsocket_dir: \"/tmp/a\\\"b\"\nprofiles: {p: {}}",
		"vault: {address: https://v}\nprofiles: {forward: {}}",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("accepted %q", doc)
		}
	}
}

func TestVaultAddressMustProtectTheToken(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://vault.example.com": true, "http://127.0.0.1:8200": true, "http://[::1]:8200": true,
		"http://localhost:8200": true, "unix:///run/vault.sock": true,
		"http://vault.example.com": false, "http://127.0.0.1.example.com": false, "vault.example.com:8200": false,
	} {
		_, err := Parse([]byte("vault: {address: \"" + address + "\"}\nprofiles: {p: {}}\n"))
		if (err == nil) != ok {
			t.Errorf("%s: err = %v, want accepted=%t", address, err, ok)
		}
	}
}
