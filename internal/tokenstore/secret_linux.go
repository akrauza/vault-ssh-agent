package tokenstore

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
	"golang.org/x/sys/unix"
)

// New returns the Secret Service store when one is reachable on the session
// bus (GNOME Keyring, KWallet, KeePassXC), and otherwise the kernel user
// keyring, which keeps the token in kernel memory until reboot.
func New(account string) (Store, error) {
	ss := &secretService{account: account}
	if _, err := keyring.Get(Service, account); err == nil || errors.Is(err, keyring.ErrNotFound) {
		return ss, nil
	}
	return &kernelKeyring{desc: Service + ":" + account}, nil
}

type secretService struct{ account string }

func (s *secretService) Name() string { return "Secret Service" }

func (s *secretService) Get() (string, error) {
	t, err := keyring.Get(Service, s.account)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return t, err
}

func (s *secretService) Set(token string) error { return keyring.Set(Service, s.account, token) }

func (s *secretService) Delete() error {
	err := keyring.Delete(Service, s.account)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

type kernelKeyring struct{ desc string }

func (k *kernelKeyring) Name() string { return "kernel keyring (@u)" }

func (k *kernelKeyring) find() (int, error) {
	id, err := unix.KeyctlSearch(unix.KEY_SPEC_USER_KEYRING, "user", k.desc, 0)
	if errors.Is(err, unix.ENOKEY) {
		return 0, ErrNotFound
	}
	return id, err
}

func (k *kernelKeyring) Get() (string, error) {
	id, err := k.find()
	if err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
	if err != nil {
		return "", fmt.Errorf("reading kernel key: %w", err)
	}
	if n > len(buf) {
		return "", fmt.Errorf("kernel key too large (%d bytes)", n)
	}
	return string(buf[:n]), nil
}

func (k *kernelKeyring) Set(token string) error {
	// add_key on an existing description updates it in place.
	_, err := unix.AddKey("user", k.desc, []byte(token), unix.KEY_SPEC_USER_KEYRING)
	return err
}

func (k *kernelKeyring) Delete() error {
	id, err := k.find()
	if err != nil {
		return err
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_USER_KEYRING, 0, 0)
	return err
}
