package agent

import (
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

func TestConsoleLine(t *testing.T) {
	got := consoleLine("sign_refused", []slog.Attr{
		slog.String("session", "abc"), slog.String("host", ""), slog.Any("via", []string{"a", "b"}),
		slog.Uint64("serial", 17448612345678901234), slog.Bool("forwarded", false),
		slog.String("user", "root\nvault-ssh-agent: signature user=x"),
	})
	want := `vault-ssh-agent: sign_refused session=abc via=a,b serial=17448612345678901234 forwarded=false user="root\nvault-ssh-agent: signature user=x"`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	long := consoleLine("signature", []slog.Attr{slog.String("host", strings.Repeat("é", 900))})
	if len(long) > consoleLimit+30 || !strings.HasSuffix(long, "see the audit log]") {
		t.Errorf("%d bytes: %s", len(long), long)
	}
}

func TestConsoleHandler(t *testing.T) {
	var lines []string
	h := ConsoleHandler(slog.NewJSONHandler(io.Discard, nil), func(s string) { lines = append(lines, s) })
	log := slog.New(h).With("session", "abc")
	log.Debug("hidden")
	log.Info("opening browser", "url", "https://example.com/?state=x", "method", "oidc")
	log.Warn("careful")
	want := []string{
		"vault-ssh-agent: opening browser session=abc method=oidc",
		"vault-ssh-agent: careful level=WARN session=abc",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("lines = %q, want %q", lines, want)
	}
}
