// Package tokenstore keeps the agent's own Vault token in the operating
// system's secret store: the login Keychain on macOS, and the Secret Service
// (or the kernel keyring when no Secret Service is running) on Linux.
package tokenstore

import "errors"

// Service is the service name the token is stored under.
const Service = "vault-ssh-agent"

// ErrNotFound is returned by Get when no token has been stored.
var ErrNotFound = errors.New("no token stored")

// Store persists a single token, keyed by an account name (the Vault address).
type Store interface {
	Get() (string, error)
	Set(token string) error
	Delete() error
	// Name describes the backing store, for status output.
	Name() string
}

// Memory is an in-process Store, for tests.
type Memory struct{ Token string }

func (m *Memory) Get() (string, error) {
	if m.Token == "" {
		return "", ErrNotFound
	}
	return m.Token, nil
}
func (m *Memory) Set(token string) error { m.Token = token; return nil }
func (m *Memory) Delete() error          { m.Token = ""; return nil }
func (m *Memory) Name() string           { return "memory" }
