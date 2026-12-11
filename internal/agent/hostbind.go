package agent

// OpenSSH 8.9+ sends session-bind@openssh.com on every agent connection
// before listing identities. It names the server being authenticated to,
// proven by that server's signature over the session ID; a forwarded agent
// connection also gets a bind (forwarding=true) for each hop it crosses.

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

// SessionBindExtension is OpenSSH's host-binding extension.
const SessionBindExtension = "session-bind@openssh.com"

type hostBind struct {
	hostKey    ssh.PublicKey
	sessionID  []byte
	forwarding bool
}

// parseSessionBind decodes and verifies a session-bind request.
func parseSessionBind(contents []byte) (*hostBind, error) {
	var msg struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return nil, fmt.Errorf("malformed session-bind: %w", err)
	}
	hk, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return nil, fmt.Errorf("session-bind host key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(msg.Signature, &sig); err != nil {
		return nil, fmt.Errorf("session-bind signature: %w", err)
	}
	if err := hk.Verify(msg.SessionID, &sig); err != nil {
		return nil, fmt.Errorf("session-bind signature does not verify: %w", err)
	}
	return &hostBind{hostKey: hk, sessionID: msg.SessionID, forwarding: msg.Forwarding}, nil
}

// hostFingerprint identifies a server by its (plain) host key.
func hostFingerprint(k ssh.PublicKey) string {
	if c, ok := k.(*ssh.Certificate); ok {
		k = c.Key
	}
	return ssh.FingerprintSHA256(k)
}
