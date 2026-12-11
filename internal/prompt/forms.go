package prompt

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// ErrCancelled means the person dismissed a setup dialog.
var ErrCancelled = errors.New("cancelled")

//go:embed forms.applescript
var formsScript string

// Forms are the native macOS dialogs that setup and install ask through when
// there is no terminal.
type Forms struct{}

func (Forms) run(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "osascript", append([]string{"-e", formsScript}, args...)...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if strings.Contains(string(ee.Stderr), "(-128)") {
				return "", ErrCancelled
			}
			return "", fmt.Errorf("dialog: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return "", err
	}
	// Only the newline osascript adds: an answer may end in spaces.
	return strings.TrimSuffix(string(out), "\n"), nil
}

// Choose lists items and returns the index of the one picked.
func (f Forms) Choose(ctx context.Context, message string, items []string, def int) (int, error) {
	picked, err := f.run(ctx, append([]string{"choose", message, strconv.Itoa(def + 1)}, items...)...)
	if err != nil {
		return 0, err
	}
	if i := slices.Index(items, picked); i >= 0 {
		return i, nil
	}
	return 0, fmt.Errorf("unexpected dialog result %q", picked)
}

// Confirm asks a yes/no question.
func (f Forms) Confirm(ctx context.Context, message string, def bool) (bool, error) {
	button := "No"
	if def {
		button = "Yes"
	}
	answer, err := f.run(ctx, "confirm", message, button)
	return answer == "Yes", err
}

// Text asks for a line of text, hidden if it is a secret.
func (f Forms) Text(ctx context.Context, message, def string, secret bool) (string, error) {
	if secret {
		return f.run(ctx, "secret", message)
	}
	return f.run(ctx, "text", message, def)
}

// Info shows a message.
func (f Forms) Info(ctx context.Context, message string) error {
	_, err := f.run(ctx, "info", message)
	return err
}

// Admin runs a shell command as root, after macOS asks for an
// administrator's name and password.
func (f Forms) Admin(ctx context.Context, message, command string) error {
	_, err := f.run(ctx, "admin", message, command)
	return err
}
