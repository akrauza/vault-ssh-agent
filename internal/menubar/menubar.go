// Package menubar shows the agent's menu bar item on macOS. It needs no app
// bundle: the agent process itself runs the AppKit event loop on its main
// thread and owns an NSStatusItem. The menu's contents come from a Model,
// rebuilt each time the menu opens.
package menubar

import "errors"

// ErrUnsupported is returned by Run on platforms without a menu bar item.
var ErrUnsupported = errors.New("menu bar item not supported on this platform")

// Item is one line in the menu.
type Item struct {
	Title string
	// Indent nests the item visually under the one before.
	Indent int
	// Action runs (on its own goroutine) when the item is chosen. Items
	// without one are shown as information.
	Action func()
	// Disabled greys out an item that has an action but can't run now.
	Disabled  bool
	Submenu   []Item
	Separator bool
}

// Separator is a menu separator line.
var Separator = Item{Separator: true}

// Model supplies the menu. Both methods are called on the UI thread and
// must return quickly; do slow work elsewhere and cache it.
type Model interface {
	Items() []Item
	// Active selects the normal icon; false dims it (e.g. no Vault token).
	Active() bool
}
