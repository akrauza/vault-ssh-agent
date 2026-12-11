package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// ui asks questions on the terminal. With auto set it never reads input
// and every question returns its default, which is how 'setup -yes' works.
type ui struct {
	r    *bufio.Reader
	w    io.Writer
	fd   int // terminal file descriptor for hidden input; -1 if none
	auto bool

	// With gui set, questions are dialogs rather than lines on w.
	gui  dialogs
	ctx  context.Context
	text *strings.Builder
}

func openTTY() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }

func newLineReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }

// newTTYUI returns a ui on the controlling terminal, for commands other
// than setup that may need to prompt (e.g. a password during login).
func newTTYUI() (*ui, func(), error) {
	tty, err := openTTY()
	if err != nil {
		return nil, nil, fmt.Errorf("no terminal for prompts: %w", err)
	}
	return &ui{r: newLineReader(tty), w: os.Stdout, fd: int(tty.Fd())}, func() { tty.Close() }, nil
}

const maxAttempts = 3

var errInputEnded = errors.New("input ended before setup finished")

func (u *ui) printf(format string, a ...any) { fmt.Fprintf(u.w, format, a...) }

func (u *ui) section(title string) { u.printf("\n== %s ==\n", title) }

func (u *ui) readLine() (string, error) {
	line, err := u.r.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		if errors.Is(err, io.EOF) {
			return "", errInputEnded
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// Prompt implements auth.Prompter, hiding input for secrets.
func (u *ui) Prompt(label string, secret bool) (string, error) {
	if u.auto {
		return "", fmt.Errorf("%s is needed but setup is running with -yes", label)
	}
	if u.gui != nil {
		return u.gui.Text(u.ctx, u.message(label), "", secret)
	}
	u.printf("%s: ", label)
	if secret && u.fd >= 0 && term.IsTerminal(u.fd) {
		b, err := term.ReadPassword(u.fd)
		u.printf("\n")
		return string(b), err
	}
	return u.readLine()
}

// ask returns the answer, or def when the answer is blank.
func (u *ui) ask(label, def string) (string, error) {
	if u.auto {
		return def, nil
	}
	if u.gui != nil {
		ans, err := u.gui.Text(u.ctx, u.message(label), def, false)
		if ans = strings.TrimSpace(ans); err != nil || ans == "" {
			return def, err
		}
		return ans, nil
	}
	if def != "" {
		u.printf("%s [%s]: ", label, def)
	} else {
		u.printf("%s: ", label)
	}
	ans, err := u.readLine()
	if err != nil || ans == "" {
		return def, err
	}
	return ans, nil
}

// required is ask, but insists on a non-empty answer.
func (u *ui) required(label, def string) (string, error) {
	if u.auto {
		if def == "" {
			return "", fmt.Errorf("%s is required; set it in the config or run setup without -yes", strings.ToLower(label))
		}
		return def, nil
	}
	for i := 0; i < maxAttempts; i++ {
		ans, err := u.ask(label, def)
		if err != nil || ans != "" {
			return ans, err
		}
		u.printf("  A value is required.\n")
	}
	return "", fmt.Errorf("no value given for %s", strings.ToLower(label))
}

func (u *ui) confirm(label string, def bool) (bool, error) {
	if u.auto {
		return def, nil
	}
	if u.gui != nil {
		return u.gui.Confirm(u.ctx, u.message(label), def)
	}
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for i := 0; i < maxAttempts; i++ {
		u.printf("%s %s: ", label, hint)
		ans, err := u.readLine()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(ans) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		u.printf("  Please answer y or n.\n")
	}
	return false, fmt.Errorf("no valid answer to %q", label)
}

type choice struct{ value, help string }

// choose shows a numbered menu; the answer may be a number or a value.
func (u *ui) choose(label string, choices []choice, def string) (string, error) {
	if u.auto {
		return def, nil
	}
	if u.gui != nil {
		items, d := make([]string, len(choices)), 0
		for i, c := range choices {
			items[i] = c.value + " — " + c.help
			if c.value == def {
				d = i
			}
		}
		i, err := u.gui.Choose(u.ctx, u.message(label), items, d)
		if err != nil {
			return "", err
		}
		return choices[i].value, nil
	}
	u.printf("%s:\n", label)
	defIdx := 0
	for i, c := range choices {
		marker := " "
		if c.value == def {
			marker, defIdx = "*", i+1
		}
		u.printf("  %s %d) %-9s %s\n", marker, i+1, c.value, c.help)
	}
	for i := 0; i < maxAttempts; i++ {
		u.printf("Choose [%d]: ", defIdx)
		ans, err := u.readLine()
		if err != nil {
			return "", err
		}
		if ans == "" {
			return def, nil
		}
		if n, err := strconv.Atoi(ans); err == nil && n >= 1 && n <= len(choices) {
			return choices[n-1].value, nil
		}
		for _, c := range choices {
			if strings.EqualFold(ans, c.value) {
				return c.value, nil
			}
		}
		u.printf("  Enter a number from 1 to %d.\n", len(choices))
	}
	return "", fmt.Errorf("no valid choice for %s", strings.ToLower(label))
}
