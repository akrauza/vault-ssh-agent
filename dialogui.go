package main

import (
	"context"
	"strings"
)

// dialogs are the windows setup and install ask through when opened as an
// app; prompt.Forms in real use.
type dialogs interface {
	Choose(ctx context.Context, message string, items []string, def int) (int, error)
	Confirm(ctx context.Context, message string, def bool) (bool, error)
	Text(ctx context.Context, message, def string, secret bool) (string, error)
	Info(ctx context.Context, message string) error
	Admin(ctx context.Context, message, command string) error
}

// maxMessage keeps a dialog on screen; the end of the text is what matters.
const maxMessage = 1500

// newDialogUI asks in dialogs. What would have been printed is collected and
// shown above the next question.
func newDialogUI(ctx context.Context, d dialogs) *ui {
	u := &ui{ctx: ctx, gui: d, text: &strings.Builder{}, fd: -1}
	u.w = u.text
	return u
}

// message is the collected text followed by label, and starts a new collection.
func (u *ui) message(label string) string {
	text := []rune(strings.TrimSpace(u.text.String()))
	u.text.Reset()
	if len(text) == 0 {
		return label
	}
	if len(text) > maxMessage {
		text = append([]rune("…"), text[len(text)-maxMessage:]...)
	}
	if label == "" {
		return string(text)
	}
	return string(text) + "\n\n" + label
}

// done shows whatever is still waiting to be read.
func (u *ui) done() error {
	if m := u.message(""); m != "" {
		return u.gui.Info(u.ctx, m)
	}
	return nil
}
