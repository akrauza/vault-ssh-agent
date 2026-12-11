package agent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func readAudit(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not JSON: %s", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

func TestAuditTrail(t *testing.T) {
	a, _ := newApprovingAgent(t, &fakeApprover{confirm: true}, "")
	path := filepath.Join(t.TempDir(), "logs", "audit.log")
	if err := a.OpenAudit(path); err != nil {
		t.Fatal(err)
	}

	connect := func() (func(string) error, func() error) {
		c := dialScope(t, a, ubuntuOnly)
		keys, err := c.List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("keys = %d, err %v", len(keys), err)
		}
		pk, _ := ssh.ParsePublicKey(keys[0].Blob)
		sign := func(user string) error {
			_, err := c.Sign(pk, loginData("sid", user, keys[0].Blob, nil))
			return err
		}
		return sign, c.RemoveAll
	}
	sign, removeAll := connect()
	if err := sign("ubuntu"); err != nil {
		t.Fatal(err)
	}
	sign("root\n{\"msg\":\"forged\"}")
	removeAll()

	var got []string
	var session any
	for _, r := range readAudit(t, path) {
		got = append(got, r["msg"].(string))
		if r["msg"] == "certificate_issued" {
			for _, field := range []string{"serial", "valid_after", "valid_before", "ttl_seconds"} {
				if r[field] == nil || r[field] == "" {
					t.Errorf("certificate_issued has no %s: %v", field, r)
				}
			}
			if r["token_accessor"] != "acc-1" || r["vault_request_id"] != "req-1" {
				t.Errorf("certificate_issued Vault ids: %v", r)
			}
		}
		if session == nil {
			session = r["session"]
		}
		if r["session"] != session || len(r["session"].(string)) != 16 {
			t.Errorf("session = %v, want %v", r["session"], session)
		}
		if r["client_pid"] != float64(os.Getpid()) || r["client"] == "" {
			t.Errorf("client = %v %q, want this process", r["client_pid"], r["client"])
		}
		if r["msg"] == "signature" && (r["user"] != "ubuntu" || r["serial"] == nil || r["ssh_session"] == nil) {
			t.Errorf("signature record: %v", r)
		}
	}
	want := []string{"approval", "certificate_issued", "signature", "sign_refused", "manage"}
	if len(got) != len(want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("records = %v, want %v", got, want)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}

	// A second connection has its own ID, and a removed log is started again.
	os.Remove(path)
	sign, _ = connect()
	if err := sign("ubuntu"); err != nil {
		t.Fatal(err)
	}
	again := readAudit(t, path)
	if len(again) == 0 || again[len(again)-1]["session"] == session {
		t.Errorf("after removal: %v", again)
	}

	// No record, no signature.
	os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sign("ubuntu"); err == nil {
		t.Error("signed without being able to record it")
	}
}
