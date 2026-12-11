package prompt

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akrauza/vault-ssh-agent/internal/agent"
)

var req = agent.Approval{
	Host:        "app-01",
	Fingerprint: "SHA256:abc",
	Via:         []string{"192.0.2.10"},
	Accounts: []agent.Account{
		{Profile: "app_ubuntu", Role: "ssh-client-signer/sign/app_ubuntu", Principals: []string{"ubuntu"}},
		{Profile: "svc_deploy", Role: "ssh-client-signer/sign/svc_deploy", Principals: []string{"svc-deploy"}},
		{Profile: "self", Role: "ssh-client-signer/sign/self"},
	},
}

func TestIndexOf(t *testing.T) {
	for answer, want := range map[string]int{
		"ubuntu\n":                 0,
		"ubuntu (app_ubuntu)":      0,
		"svc-deploy":               1,
		"svc_deploy":               1,
		"self (role default user)": 2,
		"":                         -1,
		"root":                     -1,
	} {
		if got := indexOf(req, answer); got != want {
			t.Errorf("indexOf(%q) = %d, want %d", answer, got, want)
		}
	}
}

func TestText(t *testing.T) {
	if got := chooseHeadline(req); got != "SSH login to app-01" {
		t.Errorf("choose headline = %q", got)
	}
	d := chooseDetail(req)
	for _, want := range []string{"Via 192.0.2.10", "Host key\nSHA256:abc", "after 60 seconds"} {
		if !strings.Contains(d, want) {
			t.Errorf("choose detail missing %q:\n%s", want, d)
		}
	}
	one := req
	one.Accounts = req.Accounts[:1]
	if got := confirmHeadline(one); got != "Allow SSH login to app-01?" {
		t.Errorf("confirm headline = %q", got)
	}
	if got := confirmDetail(one); !strings.HasPrefix(got, "As ubuntu · Vault role ssh-client-signer/sign/app_ubuntu\nHost key\nSHA256:abc\nVia 192.0.2.10") {
		t.Errorf("confirm detail = %q", got)
	}
	unknown := agent.Approval{Fingerprint: "SHA256:zzz", Accounts: one.Accounts}
	if got := confirmHeadline(unknown); got != "Allow SSH login to an unknown host?" {
		t.Errorf("unknown host headline = %q", got)
	}
}

func TestLabelsDisambiguate(t *testing.T) {
	got := agent.Labels([]agent.Account{
		{Profile: "prod_ubuntu", Principals: []string{"ubuntu"}},
		{Profile: "lab_ubuntu", Principals: []string{"ubuntu"}},
		{Profile: "app_centos", Principals: []string{"centos"}},
	})
	if strings.Join(got, "|") != "ubuntu (prod_ubuntu)|ubuntu (lab_ubuntu)|centos" {
		t.Errorf("labels = %v", got)
	}
}

func TestDialogScriptEmbedded(t *testing.T) {
	if !strings.Contains(dialogScript, "NSAlert") || strings.Contains(dialogScript, "%s") {
		t.Error("dialog script missing or templated")
	}
}

// fakeDialog writes a script that prints answer and exits with code.
func fakeDialog(t *testing.T, answer string, code int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "dialog")
	script := "#!/bin/sh\nprintf '%s' \"$SSH_ASKPASS_PROMPT\" > \"$0.env\"\necho '" + answer + "'\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAskpass(t *testing.T) {
	ctx := context.Background()
	p := &askpass{path: fakeDialog(t, "svc-deploy", 0)}
	if i, err := p.Choose(ctx, req); err != nil || i != 1 {
		t.Fatalf("Choose = %d, %v", i, err)
	}
	ok, err := p.Confirm(ctx, req)
	if err != nil || !ok {
		t.Fatalf("Confirm = %v, %v", ok, err)
	}
	if env, _ := os.ReadFile(p.path + ".env"); string(env) != "confirm" {
		t.Errorf("SSH_ASKPASS_PROMPT = %q", env)
	}

	deny := &askpass{path: fakeDialog(t, "", 1)}
	if ok, err := deny.Confirm(ctx, req); err != nil || ok {
		t.Fatalf("cancelled dialog: ok=%v err=%v; want a plain refusal", ok, err)
	}
}

func TestZenity(t *testing.T) {
	ctx := context.Background()
	z := &zenity{path: fakeDialog(t, "ubuntu", 0)}
	if i, err := z.Choose(ctx, req); err != nil || i != 0 {
		t.Fatalf("Choose = %d, %v", i, err)
	}
	if i, err := (&zenity{path: fakeDialog(t, "", 1)}).Choose(ctx, req); err != nil || i != -1 {
		t.Fatalf("cancelled Choose = %d, %v", i, err)
	}
}
