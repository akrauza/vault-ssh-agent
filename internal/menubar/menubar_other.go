//go:build !darwin

package menubar

import "context"

// Run reports that there is no menu bar item on this platform.
func Run(ctx context.Context, m Model) error { return ErrUnsupported }
