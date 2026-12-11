package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// dialScope serves a with sc and returns a client for it.
func dialScope(t *testing.T, a *Agent, sc Scope) agent.ExtendedAgent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	path := serveSocket(t, func(ln net.Listener) { a.Serve(ctx, ln, sc) })
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return agent.NewClient(conn)
}

// A peer on another host must not be able to touch the person's other keys
// or the agent itself, however it got the connection.
func TestForwardedPeerCannotReachUpstreamOrManageAgent(t *testing.T) {
	cases := map[string]struct {
		scope Scope
		bind  func(*testing.T, agent.ExtendedAgent)
	}{
		"forward.sock": {scope: Scope{Prompt: PromptChoose, Forwarded: true, Upstream: true}},
		"agent.sock after a forwarding bind": {
			scope: Scope{Upstream: true, Prompt: PromptChoose},
			bind: func(t *testing.T, c agent.ExtendedAgent) {
				if _, err := c.Extension(SessionBindExtension, bindMsg(t, hostSigner(t), []byte("sid"), true)); err != nil {
					t.Fatal(err)
				}
			},
		},
		"agent.sock after an unverifiable bind": {
			scope: Scope{Upstream: true, Prompt: PromptChoose},
			bind: func(t *testing.T, c agent.ExtendedAgent) {
				c.Extension(SessionBindExtension, []byte("garbage"))
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			up, upPub := startUpstream(t)
			ap := &fakeApprover{choose: func(Approval) int { return -1 }}
			a, _ := newApprovingAgent(t, ap, up)
			c := dialScope(t, a, tc.scope)
			if tc.bind != nil {
				tc.bind(t, c)
			}

			if keys, err := c.List(); err != nil || len(keys) != 0 {
				t.Errorf("refused peer listed %d keys (err %v)", len(keys), err)
			}
			if _, err := c.Sign(upPub, []byte("x")); err == nil {
				t.Error("signed with an upstream key")
			}
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			if err := c.Add(agent.AddedKey{PrivateKey: k}); err == nil {
				t.Error("added a key")
			}
			if err := c.Remove(upPub); err == nil {
				t.Error("removed a key")
			}
			if err := c.RemoveAll(); err == nil {
				t.Error("removed all keys")
			}
			if err := c.Lock([]byte("attacker")); err == nil {
				t.Error("locked the agent")
			}
			if err := c.Unlock([]byte("guess")); err == nil {
				t.Error("unlock was accepted")
			}
			if _, err := c.Extension(StatusExtension, nil); err == nil {
				t.Error("read agent status")
			}

			// The upstream agent is untouched.
			local := dialScope(t, a, Scope{Upstream: true, Prompt: PromptNone, Profiles: []string{}})
			keys, err := local.List()
			if err != nil || len(keys) != 1 {
				t.Fatalf("upstream keys = %d (err %v), want 1", len(keys), err)
			}
			if pk, err := ssh.ParsePublicKey(keys[0].Blob); err != nil || string(pk.Marshal()) != string(upPub.Marshal()) {
				t.Error("upstream key changed")
			}
		})
	}
}
