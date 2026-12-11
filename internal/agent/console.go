package agent

// On macOS a copy of each audit record and log line also goes to the unified
// log, which Console shows and which programs running as the person can't edit.

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"unicode"
)

// consoleLimit is under the roughly 1 KiB at which the unified log cuts a
// message off.
const consoleLimit = 1000

// consoleLine formats a record as one plain line. Console already shows the
// time; the app's name is what to search for.
func consoleLine(event string, attrs []slog.Attr) string {
	var b strings.Builder
	b.WriteString("vault-ssh-agent: " + event)
	for _, a := range attrs {
		v := a.Value.String()
		if list, ok := a.Value.Any().([]string); ok {
			v = strings.Join(list, ",")
		}
		if v == "" {
			continue
		}
		// Quoting keeps a value from starting a line or posing as a field.
		if strings.ContainsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) || r == '"' || r == '=' }) {
			v = strconv.Quote(v)
		}
		b.WriteString(" " + a.Key + "=" + v)
	}
	line := b.String()
	if len(line) > consoleLimit {
		line = strings.ToValidUTF8(line[:consoleLimit], "") + " [cut; see the audit log]"
	}
	return line
}

// consoleWriter feeds one long-running logger process. It never blocks the
// agent: the audit file is the record that signing depends on.
func consoleWriter(log *slog.Logger) func(string) {
	lines := make(chan string, 256)
	go func() {
		var cmd *exec.Cmd
		var in io.WriteCloser
		var out *bufio.Writer
		for line := range lines {
			if cmd == nil {
				c := exec.Command("/usr/bin/logger", "-p", "auth.notice")
				pipe, err := c.StdinPipe()
				if err == nil {
					err = c.Start()
				}
				if err != nil {
					log.Warn("writing to the system log", "err", err)
					continue
				}
				cmd, in, out = c, pipe, bufio.NewWriter(pipe)
			}
			out.WriteString(line + "\n")
			if err := out.Flush(); err != nil {
				log.Warn("writing to the system log", "err", err)
				in.Close()
				cmd.Wait()
				cmd = nil
			}
		}
	}()
	return func(line string) {
		select {
		case lines <- line:
		default:
			log.Warn("system log is not keeping up; a record is only in the audit file")
		}
	}
}

// SystemLog returns a function that writes a line to the macOS unified log,
// or nil on other systems. log reports its failures, so it must not itself
// write there.
func SystemLog(log *slog.Logger) func(string) {
	if runtime.GOOS != "darwin" {
		return nil
	}
	return consoleWriter(log)
}

// MirrorAudit also sends audit records to send, as returned by SystemLog.
func (a *Agent) MirrorAudit(send func(string)) { a.console = send }

// ConsoleHandler logs to next and sends a plain copy of each line at Info or
// above to send.
func ConsoleHandler(next slog.Handler, send func(string)) slog.Handler {
	if send == nil {
		return next
	}
	return &consoleHandler{next: next, send: send}
}

type consoleHandler struct {
	next  slog.Handler
	send  func(string)
	attrs []slog.Attr
}

func (h *consoleHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h *consoleHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelInfo {
		var attrs []slog.Attr
		if r.Level > slog.LevelInfo {
			attrs = append(attrs, slog.String("level", r.Level.String()))
		}
		attrs = append(attrs, h.attrs...)
		r.Attrs(func(a slog.Attr) bool {
			// A login URL carries one-time values; keep it out of a log
			// that others on the machine may read.
			if a.Key != "url" {
				attrs = append(attrs, a)
			}
			return true
		})
		h.send(consoleLine(r.Message, attrs))
	}
	return h.next.Handle(ctx, r)
}

func (h *consoleHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &consoleHandler{next: h.next.WithAttrs(attrs), send: h.send, attrs: append(h.attrs[:len(h.attrs):len(h.attrs)], attrs...)}
}

// WithGroup is unused by the agent; the plain copy ignores groups.
func (h *consoleHandler) WithGroup(name string) slog.Handler {
	return &consoleHandler{next: h.next.WithGroup(name), send: h.send, attrs: h.attrs}
}
