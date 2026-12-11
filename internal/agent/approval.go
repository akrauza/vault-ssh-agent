package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// PromptMode says how a socket asks before offering Vault certificates.
type PromptMode int

const (
	// PromptNone offers certificates without asking.
	PromptNone PromptMode = iota
	// PromptConfirm asks Allow/Deny for the socket's certificates.
	PromptConfirm
	// PromptChoose asks which account to use; only that one is offered.
	PromptChoose
)

// Scope selects what one socket offers.
type Scope struct {
	// Profiles limits the socket to these profile names; nil means all.
	Profiles []string
	// Upstream passes the upstream agent's keys through (never prompted).
	Upstream bool
	Prompt   PromptMode
	// Forwarded marks a socket meant to be forwarded to other hosts. Its
	// peers may only list and use approved certificates.
	Forwarded bool
}

// Account is one choice in an approval prompt.
type Account struct {
	Profile    string
	Role       string   // "<mount>/sign/<role>"
	Principals []string // empty when Vault picks the role's default_user
}

// Label is how the account is shown to the person.
func (a Account) Label() string {
	if len(a.Principals) == 0 {
		return a.Profile + " (role default user)"
	}
	return strings.Join(a.Principals, ",") + " (" + a.Profile + ")"
}

// Labels returns a short label per account: the login name, with the
// profile added only where two accounts share a name.
func Labels(accounts []Account) []string {
	short := func(a Account) string {
		if len(a.Principals) == 0 {
			return a.Profile + " (role default user)"
		}
		return strings.Join(a.Principals, ",")
	}
	seen := map[string]int{}
	for _, a := range accounts {
		seen[short(a)]++
	}
	out := make([]string, len(accounts))
	for i, a := range accounts {
		out[i] = short(a)
		if seen[out[i]] > 1 {
			out[i] = a.Label()
		}
	}
	return out
}

// Approval describes a connection asking to use Vault certificates.
type Approval struct {
	// Host is the destination's name from known_hosts, or "".
	Host string
	// Fingerprint is the destination's verified host key, or "" when the
	// client sent no session-bind (OpenSSH < 8.9 or another client).
	Fingerprint string
	// Via lists forwarding hops (names or fingerprints), nearest first.
	Via      []string
	Accounts []Account
}

// Destination is a one-line description of where the login is going.
func (a Approval) Destination() string {
	var b strings.Builder
	switch {
	case a.Host != "":
		b.WriteString(a.Host)
	case a.Fingerprint != "":
		b.WriteString("unknown host " + a.Fingerprint)
	default:
		b.WriteString("an unidentified host")
	}
	if len(a.Via) > 0 {
		b.WriteString(" via " + strings.Join(a.Via, " → "))
	}
	return b.String()
}

// Approver asks the person. Implementations must honour ctx's deadline
// and treat a timeout as a refusal.
type Approver interface {
	// Choose returns the index of the chosen account, or -1 to refuse.
	Choose(ctx context.Context, a Approval) (int, error)
	// Confirm asks whether to allow a.Accounts.
	Confirm(ctx context.Context, a Approval) (bool, error)
}

// ApprovalTimeout bounds how long a connection waits for an answer; an
// unanswered prompt is a refusal.
const ApprovalTimeout = 60 * time.Second

// SetApprover installs the prompt used by sockets whose scope asks.
// Without one, no socket prompts.
func (a *Agent) SetApprover(ap Approver) { a.approver = ap }

// SetKnownHosts sets the known_hosts files used to name hosts in prompts.
func (a *Agent) SetKnownHosts(paths []string) { a.knownHosts = paths }

// Event is one approval decision, kept for display (e.g. the menu bar).
type Event struct {
	Time        time.Time
	Destination string
	Allowed     bool
	Profiles    []string // what was allowed; empty when refused
}

// maxEvents bounds the approval history.
const maxEvents = 10

func (a *Agent) record(e Event) {
	a.eventsMu.Lock()
	defer a.eventsMu.Unlock()
	a.events = append(a.events, e)
	if len(a.events) > maxEvents {
		a.events = a.events[len(a.events)-maxEvents:]
	}
}

// RecentEvents returns recent approval decisions, newest first.
func (a *Agent) RecentEvents() []Event {
	a.eventsMu.Lock()
	defer a.eventsMu.Unlock()
	out := make([]Event, len(a.events))
	for i, e := range a.events {
		out[len(a.events)-1-i] = e
	}
	return out
}

// approved returns the profiles this session may offer and sign with,
// asking the person the first time it is needed on the connection.
func (s *session) approved() []*profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decided {
		return s.allowed
	}
	s.decided = true
	if s.mode == PromptNone || s.a.approver == nil || len(s.profiles) == 0 {
		s.shown = map[*profile][]string{}
		for _, p := range s.profiles {
			s.shown[p] = p.cfg.Principals
		}
		s.allowed = s.profiles
		return s.allowed
	}

	// One dialog at a time; parallel connections queue. The time to answer
	// starts when this one is shown, and one nobody waits for is skipped.
	s.a.promptMu.Lock()
	defer s.a.promptMu.Unlock()
	client := s.client
	if client == nil {
		client = s.ctx
	}
	if client.Err() != nil {
		s.record("approval", slog.String("result", "abandoned"))
		return nil
	}
	req := s.approvalLocked()
	s.shown = map[*profile][]string{}
	for i, p := range s.profiles {
		s.shown[p] = req.Accounts[i].Principals
	}
	ctx, cancel := context.WithTimeout(client, ApprovalTimeout)
	defer cancel()
	offered := make([]string, len(s.profiles))
	for i, p := range s.profiles {
		offered[i] = p.cfg.Name
	}
	decided := func(result string, allowed []string) {
		s.record("approval", slog.String("result", result), slog.String("host", req.Host),
			slog.String("host_key", req.Fingerprint), slog.Any("via", req.Via), slog.Bool("forwarded", s.forwarded),
			slog.Any("offered", offered), slog.Any("allowed", allowed))
	}

	if s.mode == PromptChoose && len(s.profiles) > 1 {
		i, err := s.a.approver.Choose(ctx, req)
		if err != nil {
			s.logger().Warn("approval prompt failed; refusing", "err", err)
			decided("failed: "+err.Error(), nil)
			s.a.record(Event{Time: time.Now(), Destination: req.Destination()})
			return nil
		}
		if i < 0 || i >= len(s.profiles) {
			s.logger().Info("login refused", "destination", req.Destination())
			decided("refused", nil)
			s.a.record(Event{Time: time.Now(), Destination: req.Destination()})
			return nil
		}
		s.allowed = []*profile{s.profiles[i]}
	} else {
		ok, err := s.a.approver.Confirm(ctx, req)
		if err != nil {
			s.logger().Warn("approval prompt failed; refusing", "err", err)
			decided("failed: "+err.Error(), nil)
			s.a.record(Event{Time: time.Now(), Destination: req.Destination()})
			return nil
		}
		if !ok {
			s.logger().Info("login refused", "destination", req.Destination())
			decided("refused", nil)
			s.a.record(Event{Time: time.Now(), Destination: req.Destination()})
			return nil
		}
		s.allowed = s.profiles
	}
	names := make([]string, len(s.allowed))
	for i, p := range s.allowed {
		names[i] = p.cfg.Name
	}
	s.logger().Info("login approved", "destination", req.Destination(), "profiles", names)
	decided("allowed", names)
	s.a.record(Event{Time: time.Now(), Destination: req.Destination(), Allowed: true, Profiles: names})
	return s.allowed
}

func (s *session) isApproved(p *profile) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.allowed {
		if a == p {
			return true
		}
	}
	return false
}

func (s *session) approvalLocked() Approval {
	req := s.destinationLocked()
	for _, p := range s.profiles {
		acct := Account{Profile: p.cfg.Name, Role: p.cfg.Mount + "/sign/" + p.cfg.Role, Principals: p.cfg.Principals}
		p.mu.Lock()
		if len(acct.Principals) == 0 && p.cert != nil {
			acct.Principals = p.cert.ValidPrincipals
		}
		p.mu.Unlock()
		req.Accounts = append(req.Accounts, acct)
	}
	return req
}

// destinationLocked is where session-bind says the connection leads.
func (s *session) destinationLocked() Approval {
	var req Approval
	names := s.a.hostNames()
	name := func(k ssh.PublicKey) string {
		fp := hostFingerprint(k)
		if n := names[fp]; n != "" {
			return n
		}
		return fp
	}
	if n := len(s.binds); n > 0 && !s.binds[n-1].forwarding {
		req.Fingerprint = hostFingerprint(s.binds[n-1].hostKey)
		req.Host = names[req.Fingerprint]
		for i := n - 2; i >= 0; i-- {
			req.Via = append(req.Via, name(s.binds[i].hostKey))
		}
	} else {
		for i := n - 1; i >= 0; i-- {
			req.Via = append(req.Via, name(s.binds[i].hostKey))
		}
	}
	return req
}

// bind records a verified session-bind on the session, following
// OpenSSH's rules: at most 16 hops, and nothing after the bind used for
// authentication.
func (s *session) bind(b *hostBind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decided {
		return errors.New("session-bind after identities were requested")
	}
	if n := len(s.binds); n > 0 && !s.binds[n-1].forwarding {
		return errors.New("session already bound for authentication")
	}
	if len(s.binds) >= 16 {
		return errors.New("too many session-bind hops")
	}
	s.binds = append(s.binds, b)
	return nil
}

// hostNames maps host key fingerprints to hostnames from the configured
// known_hosts files. Hashed entries can't be reversed and are skipped.
func (a *Agent) hostNames() map[string]string {
	out := map[string]string{}
	for _, path := range a.knownHosts {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			_, hosts, key, _, _, err := ssh.ParseKnownHosts(sc.Bytes())
			if err != nil || key == nil {
				continue
			}
			var plain []string
			for _, h := range hosts {
				if !strings.HasPrefix(h, "|") {
					plain = append(plain, h)
				}
			}
			fp := ssh.FingerprintSHA256(key)
			if len(plain) > 0 && out[fp] == "" {
				out[fp] = strings.Join(plain, ", ")
			}
		}
	}
	return out
}
