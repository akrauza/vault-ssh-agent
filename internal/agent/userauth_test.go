package agent

import (
	"context"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

// loginData builds what ssh asks the agent to sign; host makes it the
// host-bound variant.
func loginData(sessionID, user string, key []byte, host ssh.Signer) []byte {
	method, rest := "publickey", []byte(nil)
	if host != nil {
		method = hostboundMethod
		rest = ssh.Marshal(struct{ HostKey []byte }{host.PublicKey().Marshal()})
	}
	return ssh.Marshal(struct {
		SessionID             []byte
		Type                  byte
		User, Service, Method string
		Signed                bool
		Algorithm             string
		PublicKey             []byte
		Rest                  []byte `ssh:"rest"`
	}{[]byte(sessionID), msgUserauthRequest, user, "ssh-connection", method, true, "ssh-ed25519-cert-v01@openssh.com", key, rest})
}

// approvedUbuntu returns a client that has been allowed to use app_ubuntu,
// after running bind.
func approvedUbuntu(t *testing.T, sc Scope, bind func(agent.ExtendedAgent)) (agent.ExtendedAgent, *ssh.Certificate) {
	t.Helper()
	ap := &fakeApprover{confirm: true, choose: pick("app_ubuntu")}
	a, _ := newApprovingAgent(t, ap, "")
	c := dialScope(t, a, sc)
	if bind != nil {
		bind(c)
	}
	keys, err := c.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys = %d, err %v", len(keys), err)
	}
	pk, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	return c, pk.(*ssh.Certificate)
}

func bindTo(t *testing.T, c agent.ExtendedAgent, host ssh.Signer, sessionID string, forwarding bool) {
	t.Helper()
	if _, err := c.Extension(SessionBindExtension, bindMsg(t, host, []byte(sessionID), forwarding)); err != nil {
		t.Fatal(err)
	}
}

var ubuntuOnly = Scope{Profiles: []string{"app_ubuntu"}, Prompt: PromptConfirm}

func TestSignsOnlyTheApprovedLogin(t *testing.T) {
	host, other := hostSigner(t), hostSigner(t)
	c, cert := approvedUbuntu(t, ubuntuOnly, func(c agent.ExtendedAgent) { bindTo(t, c, host, "sid", false) })
	blob := cert.Marshal()
	wrongKey := other.PublicKey().Marshal()
	for name, data := range map[string][]byte{
		"arbitrary data":       []byte("SSHSIG something"),
		"empty":                nil,
		"another account":      loginData("sid", "root", blob, nil),
		"another session":      loginData("other-sid", "ubuntu", blob, nil),
		"another server":       loginData("sid", "ubuntu", blob, other),
		"another key":          loginData("sid", "ubuntu", wrongKey, nil),
		"trailing bytes":       append(loginData("sid", "ubuntu", blob, nil), 0),
		"trailing after bound": append(loginData("sid", "ubuntu", blob, host), 0),
	} {
		if _, err := c.Sign(cert, data); err == nil {
			t.Errorf("signed %s", name)
		}
	}
	for name, data := range map[string][]byte{
		"plain":      loginData("sid", "ubuntu", blob, nil),
		"host-bound": loginData("sid", "ubuntu", blob, host),
	} {
		sig, err := c.Sign(cert, data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := cert.Key.Verify(data, sig); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestApprovalCoversOneSession(t *testing.T) {
	// Without a session-bind the first signature fixes the session.
	c, cert := approvedUbuntu(t, ubuntuOnly, nil)
	if _, err := c.Sign(cert, loginData("first", "ubuntu", cert.Marshal(), nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sign(cert, loginData("second", "ubuntu", cert.Marshal(), nil)); err == nil {
		t.Error("one approval signed two sessions")
	}
}

func TestForwardedLoginMustNameTheServer(t *testing.T) {
	jump, dest := hostSigner(t), hostSigner(t)
	forward := Scope{Prompt: PromptChoose, Forwarded: true}

	c, cert := approvedUbuntu(t, forward, func(c agent.ExtendedAgent) {
		bindTo(t, c, jump, "hop", true)
		bindTo(t, c, dest, "sid", false)
	})
	if _, err := c.Sign(cert, loginData("sid", "ubuntu", cert.Marshal(), nil)); err == nil {
		t.Error("signed a forwarded login that doesn't name the server")
	}
	if _, err := c.Sign(cert, loginData("sid", "ubuntu", cert.Marshal(), dest)); err != nil {
		t.Error(err)
	}

	for name, bind := range map[string]func(agent.ExtendedAgent){
		"no bind":        nil,
		"no destination": func(c agent.ExtendedAgent) { bindTo(t, c, jump, "hop", true) },
	} {
		c, cert := approvedUbuntu(t, forward, bind)
		if _, err := c.Sign(cert, loginData("hop", "ubuntu", cert.Marshal(), jump)); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestRoleDefaultUserComesFromTheCertificate(t *testing.T) {
	ap := &fakeApprover{confirm: true}
	ca := newFakeCA(t)
	profiles := testProfiles()[1:]
	profiles[0].Principals = nil
	a, err := New(profiles, defaultUserCA{ca}, 0, "", discard)
	if err != nil {
		t.Fatal(err)
	}
	a.SetApprover(ap)
	c := dialScope(t, a, Scope{Prompt: PromptConfirm})
	keys, err := c.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys = %d, err %v", len(keys), err)
	}
	pk, _ := ssh.ParsePublicKey(keys[0].Blob)
	if _, err := c.Sign(pk, loginData("sid", "root", pk.Marshal(), nil)); err == nil {
		t.Error("signed for an account the certificate doesn't name")
	}
	if _, err := c.Sign(pk, loginData("sid", "jdoe", pk.Marshal(), nil)); err != nil {
		t.Error(err)
	}
}

// defaultUserCA fills in a principal, as Vault does from default_user.
type defaultUserCA struct{ *fakeCA }

func (d defaultUserCA) SignKey(ctx context.Context, req vault.SignRequest) (vault.Signed, error) {
	req.Principals = []string{"jdoe"}
	return d.fakeCA.SignKey(ctx, req)
}
