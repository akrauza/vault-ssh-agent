// Package prompt shows the approval dialogs the agent uses before offering
// a Vault certificate: a native alert on macOS (via osascript), zenity or
// $SSH_ASKPASS on Linux. Dialog text is always passed as arguments, never
// interpolated into a script.
package prompt

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/akrauza/vault-ssh-agent/internal/agent"
)

const title = "vault-ssh-agent"

// New returns the dialog implementation for this platform.
func New() (agent.Approver, error) {
	switch runtime.GOOS {
	case "darwin":
		return &osascript{}, nil
	case "linux":
		if p, err := exec.LookPath("zenity"); err == nil {
			return &zenity{path: p}, nil
		}
		if p := os.Getenv("SSH_ASKPASS"); p != "" {
			return &askpass{path: p}, nil
		}
		return nil, errors.New("no dialog available: install zenity or set SSH_ASKPASS")
	}
	return nil, fmt.Errorf("no approval dialog for %s", runtime.GOOS)
}

// --- text ---

func destination(a agent.Approval) string {
	switch {
	case a.Host != "":
		return a.Host
	case a.Fingerprint != "":
		return "an unknown host"
	}
	return "an unidentified host"
}

// notes are the small secondary lines: the hop chain and the timeout.
func notes(a agent.Approval) string {
	var lines []string
	if len(a.Via) > 0 {
		lines = append(lines, "Via "+strings.Join(a.Via, " → "))
	}
	if a.Fingerprint == "" {
		lines = append(lines, "The ssh client didn't identify the server (OpenSSH 8.9+ does).")
	}
	lines = append(lines, fmt.Sprintf("Refused automatically after %d seconds.", int(agent.ApprovalTimeout.Seconds())))
	return strings.Join(lines, "\n")
}

func fingerprint(a agent.Approval) string {
	if a.Fingerprint == "" {
		return ""
	}
	// Own line, so a full SHA256 fingerprint fits on one line in the dialog.
	return "Host key\n" + a.Fingerprint
}

func chooseHeadline(a agent.Approval) string { return "SSH login to " + destination(a) }

func chooseSummary(a agent.Approval) string {
	return "Choose the account Vault should sign a certificate for."
}

func confirmHeadline(a agent.Approval) string { return "Allow SSH login to " + destination(a) + "?" }

func confirmSummary(a agent.Approval) string {
	var as []string
	for i, l := range agent.Labels(a.Accounts) {
		as = append(as, fmt.Sprintf("As %s · Vault role %s", l, a.Accounts[i].Role))
	}
	return strings.Join(as, "\n")
}

// full joins every part, for dialogs with a single text area (Linux).
func full(summary string, a agent.Approval) string {
	parts := []string{summary}
	if fp := fingerprint(a); fp != "" {
		parts = append(parts, fp)
	}
	return strings.Join(append(parts, notes(a)), "\n")
}

func chooseDetail(a agent.Approval) string  { return full(chooseSummary(a), a) }
func confirmDetail(a agent.Approval) string { return full(confirmSummary(a), a) }

// indexOf maps a typed or selected answer back to an account.
func indexOf(a agent.Approval, answer string) int {
	answer = strings.TrimSpace(answer)
	labels := agent.Labels(a.Accounts)
	for i, acct := range a.Accounts {
		if answer == labels[i] || answer == acct.Label() || answer == acct.Profile {
			return i
		}
		for _, p := range acct.Principals {
			if answer == p {
				return i
			}
		}
	}
	return -1
}

// cancelled turns a dismissed dialog into a plain refusal, keeping real
// failures (and timeouts) as errors.
func cancelled(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("no answer: %w", ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return nil // Cancel / Deny / closed dialog
	}
	return err
}

// --- macOS ---

//go:embed dialog.applescript
var dialogScript string

type osascript struct{}

func (o *osascript) run(ctx context.Context, args ...string) (int, error) {
	out, err := exec.CommandContext(ctx, "osascript", append([]string{"-e", dialogScript}, args...)...).Output()
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("unexpected dialog result %q", out)
	}
	return n, nil
}

func (o *osascript) Choose(ctx context.Context, a agent.Approval) (int, error) {
	args := append([]string{"choose", chooseHeadline(a), chooseSummary(a), notes(a), fingerprint(a), "Log In", "Cancel"},
		agent.Labels(a.Accounts)...)
	n, err := o.run(ctx, args...)
	if err != nil {
		return -1, cancelled(ctx, err)
	}
	if n < 1 || n > len(a.Accounts) {
		return -1, nil
	}
	return n - 1, nil
}

func (o *osascript) Confirm(ctx context.Context, a agent.Approval) (bool, error) {
	n, err := o.run(ctx, "confirm", confirmHeadline(a), confirmSummary(a), notes(a), fingerprint(a), "Allow", "Deny")
	if err != nil {
		return false, cancelled(ctx, err)
	}
	return n == 1, nil
}

// --- Linux: zenity ---

type zenity struct{ path string }

func (z *zenity) Choose(ctx context.Context, a agent.Approval) (int, error) {
	text := chooseHeadline(a) + "\n\n" + chooseDetail(a)
	args := []string{"--list", "--title", title, "--text", text, "--column", "Account", "--hide-header", "--ok-label", "Log In"}
	args = append(args, agent.Labels(a.Accounts)...)
	out, err := exec.CommandContext(ctx, z.path, args...).Output()
	if err != nil {
		return -1, cancelled(ctx, err)
	}
	return indexOf(a, string(out)), nil
}

func (z *zenity) Confirm(ctx context.Context, a agent.Approval) (bool, error) {
	text := confirmHeadline(a) + "\n\n" + confirmDetail(a)
	err := exec.CommandContext(ctx, z.path, "--question", "--title", title, "--text", text,
		"--ok-label", "Allow", "--cancel-label", "Deny").Run()
	if err != nil {
		return false, cancelled(ctx, err)
	}
	return true, nil
}

// --- Linux: $SSH_ASKPASS (ssh-askpass, ksshaskpass, ...) ---

type askpass struct{ path string }

func (p *askpass) Choose(ctx context.Context, a agent.Approval) (int, error) {
	text := fmt.Sprintf("%s. Type the account to use (%s):", chooseHeadline(a), strings.Join(agent.Labels(a.Accounts), ", "))
	out, err := exec.CommandContext(ctx, p.path, text).Output()
	if err != nil {
		return -1, cancelled(ctx, err)
	}
	return indexOf(a, string(out)), nil
}

func (p *askpass) Confirm(ctx context.Context, a agent.Approval) (bool, error) {
	cmd := exec.CommandContext(ctx, p.path, confirmHeadline(a)+" "+strings.ReplaceAll(confirmDetail(a), "\n", " "))
	// OpenSSH's convention for yes/no askpass dialogs.
	cmd.Env = append(os.Environ(), "SSH_ASKPASS_PROMPT=confirm")
	if err := cmd.Run(); err != nil {
		return false, cancelled(ctx, err)
	}
	return true, nil
}

// Ask shows a plain yes/no question (e.g. before editing ~/.ssh/config)
// and reports whether okTitle was chosen.
func Ask(ctx context.Context, headline, summary, okTitle, cancelTitle string) (bool, error) {
	switch runtime.GOOS {
	case "darwin":
		n, err := (&osascript{}).run(ctx, "confirm", headline, summary, "", "", okTitle, cancelTitle)
		if err != nil {
			return false, cancelled(ctx, err)
		}
		return n == 1, nil
	case "linux":
		if p, err := exec.LookPath("zenity"); err == nil {
			err := exec.CommandContext(ctx, p, "--question", "--title", title, "--text", headline+"\n\n"+summary,
				"--ok-label", okTitle, "--cancel-label", cancelTitle).Run()
			if err != nil {
				return false, cancelled(ctx, err)
			}
			return true, nil
		}
	}
	return false, fmt.Errorf("no dialog available on %s", runtime.GOOS)
}
