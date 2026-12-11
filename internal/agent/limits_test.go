package agent

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// approverFunc runs fn for each Confirm.
type approverFunc func(context.Context) (bool, error)

func (f approverFunc) Confirm(ctx context.Context, _ Approval) (bool, error) { return f(ctx) }
func (f approverFunc) Choose(ctx context.Context, _ Approval) (int, error)   { return -1, ctx.Err() }

// serveUbuntu serves the app_ubuntu profile, asking ap, and returns the socket.
func serveUbuntu(t *testing.T, ap Approver) (*Agent, string) {
	t.Helper()
	a, _ := newApprovingAgent(t, &fakeApprover{}, "")
	a.SetApprover(ap)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return a, serveSocket(t, func(ln net.Listener) { a.Serve(ctx, ln, ubuntuOnly) })
}

func dial(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

func wait[T any](t *testing.T, ch chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for " + what)
		panic(nil)
	}
}

func TestQueuedDialogGetsFullTimeAndSkipsDepartedClients(t *testing.T) {
	asked := make(chan time.Duration, 4)
	a, path := serveUbuntu(t, approverFunc(func(ctx context.Context) (bool, error) {
		d, _ := ctx.Deadline()
		asked <- time.Until(d)
		return true, nil
	}))

	a.promptMu.Lock() // another dialog is open
	stays, leaves := dial(t, path), dial(t, path)
	done := make(chan int, 1)
	go func() {
		keys, _ := agent.NewClient(stays).List()
		done <- len(keys)
	}()
	go agent.NewClient(leaves).List()
	time.Sleep(1500 * time.Millisecond)
	leaves.Close()
	time.Sleep(100 * time.Millisecond)
	a.promptMu.Unlock()

	if left := wait(t, asked, "the dialog"); left < ApprovalTimeout-time.Second {
		t.Errorf("queued dialog had only %s to be answered", left)
	}
	if n := wait(t, done, "the list reply"); n != 1 {
		t.Errorf("listed %d keys", n)
	}
	select {
	case <-asked:
		t.Error("asked about a client that had gone")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestDisconnectClosesOpenDialog(t *testing.T) {
	open, closed := make(chan struct{}), make(chan error, 1)
	_, path := serveUbuntu(t, approverFunc(func(ctx context.Context) (bool, error) {
		close(open)
		<-ctx.Done()
		closed <- ctx.Err()
		return false, ctx.Err()
	}))
	c := dial(t, path)
	go agent.NewClient(c).List()
	wait(t, open, "the dialog")
	c.Close()
	if err := wait(t, closed, "the dialog to close"); err != context.Canceled {
		t.Errorf("dialog ended with %v", err)
	}
}

func TestRefusesOversizedRequestAndExtraConnections(t *testing.T) {
	_, path := serveUbuntu(t, &fakeApprover{})

	c := dial(t, path)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], maxRequest+1)
	c.Write(length[:])
	if _, err := c.Read(length[:]); err != io.EOF {
		t.Errorf("oversized request: err = %v, want the connection closed", err)
	}

	// Fill the socket, proving each connection is being served.
	var last net.Conn
	for range maxConns {
		last = dial(t, path)
		if _, err := agent.NewClient(last).Extension(StatusExtension, nil); err != nil {
			t.Fatal(err)
		}
	}
	extra := dial(t, path)
	if _, err := extra.Read(length[:]); err != io.EOF {
		t.Errorf("connection %d: err = %v, want it closed", maxConns+1, err)
	}
	last.Close()
	time.Sleep(200 * time.Millisecond)
	if _, err := agent.NewClient(dial(t, path)).Extension(StatusExtension, nil); err != nil {
		t.Errorf("a freed slot was not reused: %v", err)
	}
}

func TestCheckGrant(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cert := func(valid time.Duration, principals ...string) *ssh.Certificate {
		return &ssh.Certificate{ValidPrincipals: principals, ValidBefore: uint64(now.Add(valid).Unix())}
	}
	forever := cert(time.Hour, "ubuntu")
	forever.ValidBefore = ssh.CertTimeInfinity
	for name, tc := range map[string]struct {
		cert *ssh.Certificate
		want string
	}{
		"as requested":    {cert(time.Hour, "ubuntu"), ""},
		"extra principal": {cert(time.Hour, "ubuntu", "root"), "not requested"},
		"no principals":   {cert(time.Hour), "no principals"},
		"never expires":   {forever, "never expires"},
		"too long":        {cert(2*time.Hour, "ubuntu"), "outlives"},
	} {
		err := checkGrant(tc.cert, []string{"ubuntu"}, time.Hour, now)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	// A role default user and the role's ttl are Vault's to choose.
	if err := checkGrant(cert(24*time.Hour, "jdoe"), nil, 0, now); err != nil {
		t.Error(err)
	}
}
