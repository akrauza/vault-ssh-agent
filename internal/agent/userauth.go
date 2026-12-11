package agent

// A Vault certificate only ever signs one thing: the request ssh makes to
// log in (RFC 4252 section 7, plus OpenSSH's host-bound variant). Checking
// it ties the signature to what the person approved.

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

const (
	msgUserauthRequest = 50
	hostboundMethod    = "publickey-hostbound-v00@openssh.com"
)

type userauthRequest struct {
	sessionID []byte
	user      string
	publicKey ssh.PublicKey
	// hostKey is the server the request commits to; nil for plain
	// "publickey", which servers older than OpenSSH 8.9 use.
	hostKey ssh.PublicKey
}

func parseUserauth(data []byte) (*userauthRequest, error) {
	var msg struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		Signed    bool
		Algorithm string
		PublicKey []byte
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(data, &msg); err != nil || msg.Type != msgUserauthRequest || !msg.Signed {
		return nil, errors.New("not an SSH login request")
	}
	if msg.Service != "ssh-connection" {
		return nil, fmt.Errorf("login for unexpected service %q", msg.Service)
	}
	req := &userauthRequest{sessionID: msg.SessionID, user: msg.User}
	var err error
	if req.publicKey, err = ssh.ParsePublicKey(msg.PublicKey); err != nil {
		return nil, fmt.Errorf("login request key: %w", err)
	}
	switch msg.Method {
	case "publickey":
		if len(msg.Rest) != 0 {
			return nil, errors.New("trailing data in login request")
		}
	case hostboundMethod:
		var bound struct{ HostKey []byte }
		if err := ssh.Unmarshal(msg.Rest, &bound); err != nil {
			return nil, errors.New("malformed host-bound login request")
		}
		if req.hostKey, err = ssh.ParsePublicKey(bound.HostKey); err != nil {
			return nil, fmt.Errorf("login request host key: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported login method %q", msg.Method)
	}
	return req, nil
}

// authorize decides whether p's key may sign data on this connection.
func (s *session) authorize(p *profile, data []byte) (*userauthRequest, error) {
	req, err := parseUserauth(data)
	if err != nil {
		return nil, err
	}
	return req, s.permit(p, req)
}

func (s *session) permit(p *profile, req *userauthRequest) error {
	key := req.publicKey
	if c, ok := key.(*ssh.Certificate); ok {
		key = c.Key
	}
	if !bytes.Equal(key.Marshal(), p.pub.Marshal()) {
		return errors.New("login request is for a different key")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// The account must be one the person was shown. A profile that leaves it
	// to the role shows the certificate's principals once there is one.
	users := s.shown[p]
	if len(users) == 0 {
		p.mu.Lock()
		if p.cert != nil {
			users = p.cert.ValidPrincipals
		}
		p.mu.Unlock()
	}
	if !slices.Contains(users, req.user) {
		return fmt.Errorf("login as %q was not approved", req.user)
	}

	// Across a forwarding hop the other end writes both the bind and the
	// request, so the request itself has to name the server.
	if s.forwarded && (len(s.binds) == 0 || req.hostKey == nil) {
		return errors.New("forwarded login doesn't identify the server (needs OpenSSH 8.9+ on both ends)")
	}
	if n := len(s.binds); n > 0 {
		last := s.binds[n-1]
		if last.forwarding {
			return errors.New("no destination was bound for this connection")
		}
		if !bytes.Equal(last.sessionID, req.sessionID) {
			return errors.New("login request is for a different session than the one announced")
		}
		if req.hostKey != nil && hostFingerprint(req.hostKey) != hostFingerprint(last.hostKey) {
			return errors.New("login request names a different server than the one announced")
		}
	}

	// One approval covers one SSH session.
	if s.mode != PromptNone && s.a.approver != nil {
		if s.sessionID != nil && !bytes.Equal(s.sessionID, req.sessionID) {
			return errors.New("approval was already used for another session")
		}
		s.sessionID = bytes.Clone(req.sessionID)
	}
	return nil
}
