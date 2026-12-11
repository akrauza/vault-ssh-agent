package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestOpenSSHInterop drives the real ssh(1) client through the agent's
// sockets into an in-process server that trusts the fake CA.
func TestOpenSSHInterop(t *testing.T) {
	if os.Getenv("VAULT_SSH_AGENT_OPENSSH_TEST") == "" {
		t.Skip("set VAULT_SSH_AGENT_OPENSSH_TEST=1 to run against the system ssh client")
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh client")
	}

	ca := newFakeCA(t)
	a, err := New(testProfiles(), ca, 2*time.Minute, "", discard)
	if err != nil {
		t.Fatal(err)
	}
	ap := &fakeApprover{confirm: true}
	a.SetApprover(ap)
	// Short directory: unix socket paths are limited to ~104 bytes on macOS.
	dir, err := os.MkdirTemp("", "vsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sock := func(profile string) string {
		name := profile
		if name == "" {
			name = "agent"
		}
		path := filepath.Join(dir, name+".sock")
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		go a.Serve(ctx, ln, scopeFor(profile))
		return path
	}
	all, ubuntu, centos := sock(""), sock("app_ubuntu"), sock("app_centos")

	var mu sync.Mutex
	var authed []string
	attempts := 0
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return string(auth.Marshal()) == string(ca.signer.PublicKey().Marshal())
		},
	}
	srvCfg := &ssh.ServerConfig{PublicKeyCallback: func(md ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		perms, err := checker.Authenticate(md, key)
		mu.Lock()
		attempts++
		mu.Unlock()
		if err == nil {
			mu.Lock()
			authed = append(authed, md.User())
			mu.Unlock()
		}
		return perms, err
	}}
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	srvCfg.AddHostKey(hs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go acceptExec(ln, srvCfg)
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	run := func(socket, user string) ([]byte, error) {
		cmd := exec.Command(sshBin, "-F", "/dev/null", "-T",
			"-o", "IdentityAgent="+socket, "-o", "IdentitiesOnly=no",
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
			"-p", port, user+"@127.0.0.1", "true")
		cmd.Env = append(os.Environ(), "HOME="+dir)
		return cmd.CombinedOutput()
	}

	cases := []struct {
		socket, user, choose string
		confirm              bool
		ok                   bool
	}{
		{all, "ubuntu", "app_ubuntu", false, true},
		{all, "centos", "app_centos", false, true},
		{all, "centos", "", false, false}, // cancelled in the chooser
		{ubuntu, "ubuntu", "", true, true},
		{centos, "centos", "", true, true},
		{ubuntu, "ubuntu", "", false, false}, // denied
		{ubuntu, "centos", "", true, false},  // profile socket offers only its own principal
	}
	hostFP := ssh.FingerprintSHA256(hs.PublicKey())
	for _, c := range cases {
		ap.choose, ap.confirm = pick(c.choose), c.confirm
		before := ap.count()
		mu.Lock()
		attempts = 0
		mu.Unlock()

		out, err := run(c.socket, c.user)
		if (err == nil) != c.ok {
			t.Errorf("ssh via %s as %s: err=%v want ok=%t\n%s", filepath.Base(c.socket), c.user, err, c.ok, out)
		}
		if ap.count() != before+1 {
			t.Errorf("ssh via %s as %s: asked %d times, want once", filepath.Base(c.socket), c.user, ap.count()-before)
			continue
		}
		if fp := ap.asked[len(ap.asked)-1].Fingerprint; fp != hostFP {
			t.Errorf("prompt named %q; ssh should have bound the session to %s", fp, hostFP)
		}
		mu.Lock()
		if c.ok && attempts != 1 {
			t.Errorf("ssh via %s as %s: server saw %d key attempts, want exactly 1", filepath.Base(c.socket), c.user, attempts)
		}
		mu.Unlock()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(authed) != 4 {
		t.Errorf("server authenticated %v", authed)
	}
}

// acceptExec serves sessions whose exec requests all succeed immediately.
func acceptExec(ln net.Listener, cfg *ssh.ServerConfig) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				return
			}
			defer sc.Close()
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				if nc.ChannelType() != "session" {
					nc.Reject(ssh.UnknownChannelType, "")
					continue
				}
				ch, creqs, err := nc.Accept()
				if err != nil {
					continue
				}
				for r := range creqs {
					if r.Type != "exec" {
						r.Reply(false, nil)
						continue
					}
					r.Reply(true, nil)
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					ch.Close()
					break
				}
			}
		}()
	}
}
