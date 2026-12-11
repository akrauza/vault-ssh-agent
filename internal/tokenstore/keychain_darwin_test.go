package tokenstore

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestKeychainRoundTrip uses the real login Keychain with a throwaway account.
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("VAULT_SSH_AGENT_KEYCHAIN_TEST") == "" {
		t.Skip("set VAULT_SSH_AGENT_KEYCHAIN_TEST=1 to touch the login Keychain")
	}
	s, err := New(fmt.Sprintf("test-%d.invalid", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Delete() })

	if _, err := s.Get(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on empty store: %v", err)
	}
	if err := s.Set("hvs.first"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(); err != nil || got != "hvs.first" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := s.Set("hvs.second"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(); got != "hvs.second" {
		t.Fatalf("after update Get = %q", got)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete: %v", err)
	}
	if err := s.Delete(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete: %v", err)
	}
}
