package agent

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

// clockSkew is how far Vault's clock may differ from this machine's.
const clockSkew = 5 * time.Minute

// checkGrant refuses a certificate that grants more than was asked for, so
// that what the dialog shows is what the certificate can do.
func checkGrant(cert *ssh.Certificate, principals []string, ttl time.Duration, now time.Time) error {
	if len(cert.ValidPrincipals) == 0 {
		return errors.New("certificate names no principals")
	}
	if len(principals) > 0 {
		for _, u := range cert.ValidPrincipals {
			if !slices.Contains(principals, u) {
				return fmt.Errorf("certificate adds principal %q, which was not requested", u)
			}
		}
	}
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return errors.New("certificate never expires")
	}
	if ttl > 0 && validBefore(cert).After(now.Add(ttl+clockSkew)) {
		return fmt.Errorf("certificate outlives the requested ttl of %s", ttl)
	}
	return nil
}
