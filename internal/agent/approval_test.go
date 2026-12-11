package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// fakeApprover records prompts and answers from a script.
type fakeApprover struct {
	mu      sync.Mutex
	asked   []Approval
	choose  func(Approval) int
	confirm bool
	block   bool // wait for ctx to expire, like an ignored dialog
}

func (f *fakeApprover) record(ctx context.Context, a Approval) error {
	f.mu.Lock()
	f.asked = append(f.asked, a)
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (f *fakeApprover) Choose(ctx context.Context, a Approval) (int, error) {
	if err := f.record(ctx, a); err != nil {
		return -1, err
	}
	return f.choose(a), nil
}

func (f *fakeApprover) Confirm(ctx context.Context, a Approval) (bool, error) {
	if err := f.record(ctx, a); err != nil {
		return false, err
	}
	return f.confirm, nil
}

func (f *fakeApprover) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

func pick(profile string) func(Approval) int {
	return func(a Approval) int {
		for i, acct := range a.Accounts {
			if acct.Profile == profile {
				return i
			}
		}
		return -1
	}
}

func newApprovingAgent(t *testing.T, ap *fakeApprover, upstream string) (*Agent, *fakeCA) {
	t.Helper()
	ca := newFakeCA(t)
	a, err := New(testProfiles(), ca, 2*time.Minute, upstream, discard)
	if err != nil {
		t.Fatal(err)
	}
	a.SetApprover(ap)
	return a, ca
}

func comments(keys []*agent.Key) string {
	var out []string
	for _, k := range keys {
		c, _, _ := strings.Cut(k.Comment, " ")
		out = append(out, c)
	}
	return strings.Join(out, ",")
}

func TestChooseOffersOnlyTheChosenAccount(t *testing.T) {
	ap := &fakeApprover{choose: pick("app_ubuntu")}
	up, _ := startUpstream(t)
	a, ca := newApprovingAgent(t, ap, up)
	client := dialAgent(t, a, "")

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if got := comments(keys); got != CommentPrefix+"app_ubuntu,upstream" {
		t.Fatalf("offered %s", got)
	}
	if ca.calls.Load() != 1 {
		t.Errorf("only the chosen certificate should be signed; calls=%d", ca.calls.Load())
	}
	if len(ap.asked) != 1 || len(ap.asked[0].Accounts) != 2 || ap.asked[0].Accounts[0].Label() != "centos (app_centos)" {
		t.Errorf("prompt = %+v", ap.asked)
	}

	// Asked once per connection, not per request.
	client.List()
	if ap.count() != 1 {
		t.Errorf("asked %d times on one connection", ap.count())
	}
	// A new connection asks again.
	dialAgent(t, a, "").List()
	if ap.count() != 2 {
		t.Errorf("a new connection must ask again; asked %d", ap.count())
	}
}

func TestRefusedCertificateCannotSign(t *testing.T) {
	ap := &fakeApprover{choose: pick("app_ubuntu")}
	a, _ := newApprovingAgent(t, ap, "")

	// Learn the centos certificate's key from an unprompted socket.
	ap.choose = pick("app_centos")
	centosKeys, _ := dialAgent(t, a, "").List()
	centos, _ := ssh.ParsePublicKey(centosKeys[0].Blob)

	// On a connection where ubuntu was chosen, centos must not sign.
	ap.choose = pick("app_ubuntu")
	client := dialAgent(t, a, "")
	client.List()
	if _, err := client.Sign(centos, loginData("sid", "centos", centosKeys[0].Blob, nil)); err == nil {
		t.Fatal("signed with a certificate the person did not choose")
	}
	// Even without listing first.
	if _, err := dialAgent(t, a, "").Sign(centos, loginData("sid", "centos", centosKeys[0].Blob, nil)); err == nil {
		t.Fatal("signed without approval")
	}
}

func TestRecentEvents(t *testing.T) {
	ap := &fakeApprover{choose: pick("app_ubuntu")}
	a, _ := newApprovingAgent(t, ap, "")
	dialAgent(t, a, "").List()
	ap.choose = func(Approval) int { return -1 }
	dialAgent(t, a, "").List()

	ev := a.RecentEvents()
	if len(ev) != 2 || ev[0].Allowed || !ev[1].Allowed || ev[1].Profiles[0] != "app_ubuntu" {
		t.Fatalf("events = %+v", ev)
	}
	for i := 0; i < maxEvents+5; i++ {
		dialAgent(t, a, "").List()
	}
	if len(a.RecentEvents()) != maxEvents {
		t.Errorf("history not bounded: %d", len(a.RecentEvents()))
	}
}

func TestRefuseKeepsUpstreamKeys(t *testing.T) {
	ap := &fakeApprover{choose: func(Approval) int { return -1 }}
	up, _ := startUpstream(t)
	a, ca := newApprovingAgent(t, ap, up)
	keys, _ := dialAgent(t, a, "").List()
	if got := comments(keys); got != "upstream" {
		t.Fatalf("offered %s", got)
	}
	if ca.calls.Load() != 0 {
		t.Error("nothing should be signed when refused")
	}
}

func TestConfirmOnProfileSocket(t *testing.T) {
	ap := &fakeApprover{confirm: false}
	a, _ := newApprovingAgent(t, ap, "")
	if keys, _ := dialAgent(t, a, "app_ubuntu").List(); len(keys) != 0 {
		t.Fatalf("denied socket offered %d keys", len(keys))
	}
	ap.confirm = true
	keys, _ := dialAgent(t, a, "app_ubuntu").List()
	if got := comments(keys); got != CommentPrefix+"app_ubuntu" {
		t.Fatalf("offered %s", got)
	}
	if ap.asked[0].Accounts[0].Profile != "app_ubuntu" {
		t.Errorf("confirm prompt = %+v", ap.asked[0])
	}
}

func TestIgnoredPromptTimesOutAsRefusal(t *testing.T) {
	ap := &fakeApprover{block: true}
	a, _ := newApprovingAgent(t, ap, "")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	s := &session{a: a, ctx: ctx, profiles: a.profiles, mode: PromptChoose}
	if got := s.approved(); len(got) != 0 {
		t.Fatalf("timed-out prompt approved %d profiles", len(got))
	}
}

// bindMsg builds a session-bind payload signed by hostKey.
func bindMsg(t *testing.T, hostKey ssh.Signer, sessionID []byte, forwarding bool) []byte {
	t.Helper()
	sig, err := hostKey.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{hostKey.PublicKey().Marshal(), sessionID, ssh.Marshal(sig), forwarding})
}

func hostSigner(t *testing.T) ssh.Signer {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return s
}

func TestSessionBindNamesDestinationAndHops(t *testing.T) {
	jump, dest := hostSigner(t), hostSigner(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	os.WriteFile(kh, []byte(
		"bastion-01,192.0.2.10 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(jump.PublicKey())))+"\n"+
			"|1|hashed= "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(dest.PublicKey())))+"\n"), 0o600)

	ap := &fakeApprover{choose: pick("app_centos")}
	a, _ := newApprovingAgent(t, ap, "")
	a.SetKnownHosts([]string{kh})
	client := dialAgent(t, a, "")

	// Local ssh binds the forwarding hop, then the remote ssh binds its destination.
	if _, err := client.Extension(SessionBindExtension, bindMsg(t, jump, []byte("sid-1"), true)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Extension(SessionBindExtension, bindMsg(t, dest, []byte("sid-2"), false)); err != nil {
		t.Fatal(err)
	}
	client.List()

	got := ap.asked[0]
	if got.Fingerprint != ssh.FingerprintSHA256(dest.PublicKey()) || got.Host != "" {
		t.Errorf("destination = %q host=%q (hashed entries can't be named)", got.Fingerprint, got.Host)
	}
	if len(got.Via) != 1 || got.Via[0] != "bastion-01, 192.0.2.10" {
		t.Errorf("via = %v", got.Via)
	}
	if !strings.Contains(got.Destination(), "unknown host SHA256:") || !strings.Contains(got.Destination(), "via bastion-01") {
		t.Errorf("destination text = %q", got.Destination())
	}
}

func TestSessionBindRejectsBadSignatureAndRebinding(t *testing.T) {
	a, _ := newApprovingAgent(t, &fakeApprover{choose: pick("app_ubuntu")}, "")
	host, other := hostSigner(t), hostSigner(t)

	forged := bindMsg(t, other, []byte("sid"), false)
	// Swap in a different host key so the signature doesn't match.
	var m struct {
		HostKey, SessionID, Signature []byte
		Forwarding                    bool
	}
	ssh.Unmarshal(forged, &m)
	m.HostKey = host.PublicKey().Marshal()
	if _, err := dialAgent(t, a, "").Extension(SessionBindExtension, ssh.Marshal(m)); err == nil {
		t.Error("forged session-bind accepted")
	}

	client := dialAgent(t, a, "")
	if _, err := client.Extension(SessionBindExtension, bindMsg(t, host, []byte("sid"), false)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Extension(SessionBindExtension, bindMsg(t, other, []byte("sid2"), false)); err == nil {
		t.Error("rebinding after an authentication bind must be refused")
	}
}
