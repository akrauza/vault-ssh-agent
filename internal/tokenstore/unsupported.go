//go:build !darwin && !linux

package tokenstore

import (
	"fmt"
	"runtime"
)

// New reports that no secret store is implemented for this platform.
func New(account string) (Store, error) {
	return nil, fmt.Errorf("no token store implemented for %s", runtime.GOOS)
}
