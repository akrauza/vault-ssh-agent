package menubar

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// The event loop is driven by hand (nextEventMatchingMask:… then
// sendEvent:) rather than [NSApp run], so it can return cleanly when ctx
// is cancelled and the caller can run its own shutdown.

const (
	activationPolicyAccessory = 1 // no Dock icon, no menu bar takeover
	variableStatusItemLength  = -1.0
	pollInterval              = 0.5 // seconds between ctx / icon checks
)

var sel = objc.RegisterName

// controller is the Objective-C object that receives menu callbacks. All
// of its methods run on the main thread.
type controller struct {
	model   Model
	actions []func()
}

var (
	registerOnce sync.Once
	registerErr  error
	ctrlClass    objc.Class
	current      *controller // the only controller; touched on the main thread only
)

// Run shows the menu bar item until ctx is done. It must be called on the
// process's main thread (see runtime.LockOSThread in package main).
func Run(ctx context.Context, m Model) error {
	if err := load(); err != nil {
		return err
	}
	if !objc.Send[bool](objc.ID(objc.GetClass("NSThread")), sel("isMainThread")) {
		return errors.New("menubar.Run must be called on the main thread")
	}

	pool := objc.ID(objc.GetClass("NSAutoreleasePool")).Send(sel("new"))
	app := objc.ID(objc.GetClass("NSApplication")).Send(sel("sharedApplication"))
	app.Send(sel("setActivationPolicy:"), activationPolicyAccessory)
	app.Send(sel("finishLaunching"))

	current = &controller{model: m}
	ctrl := objc.ID(ctrlClass).Send(sel("new"))

	bar := objc.ID(objc.GetClass("NSStatusBar")).Send(sel("systemStatusBar"))
	item := bar.Send(sel("statusItemWithLength:"), float64(variableStatusItemLength))
	item.Send(sel("retain"))
	button := item.Send(sel("button"))
	img := objc.ID(objc.GetClass("NSImage")).Send(sel("imageWithSystemSymbolName:accessibilityDescription:"),
		nsString("key.horizontal.fill"), nsString("vault-ssh-agent"))
	if img != 0 {
		img.Send(sel("setTemplate:"), true) // follows light/dark menu bar
		button.Send(sel("setImage:"), img)
	} else {
		button.Send(sel("setTitle:"), nsString("VSA"))
	}
	button.Send(sel("setToolTip:"), nsString("vault-ssh-agent"))

	menu := objc.ID(objc.GetClass("NSMenu")).Send(sel("alloc")).Send(sel("initWithTitle:"), nsString("vault-ssh-agent"))
	menu.Send(sel("setAutoenablesItems:"), false)
	menu.Send(sel("setDelegate:"), ctrl) // rebuilt in menuNeedsUpdate:
	item.Send(sel("setMenu:"), menu)
	pool.Send(sel("drain"))

	mode := defaultRunLoopMode()
	active, first := false, true
	for ctx.Err() == nil {
		pool := objc.ID(objc.GetClass("NSAutoreleasePool")).Send(sel("new"))
		if a := m.Active(); a != active || first {
			button.Send(sel("setAppearsDisabled:"), !a)
			active, first = a, false
		}
		until := objc.ID(objc.GetClass("NSDate")).Send(sel("dateWithTimeIntervalSinceNow:"), float64(pollInterval))
		ev := app.Send(sel("nextEventMatchingMask:untilDate:inMode:dequeue:"), uint64(math.MaxUint64), until, mode, true)
		if ev != 0 {
			app.Send(sel("sendEvent:"), ev)
		}
		app.Send(sel("updateWindows"))
		pool.Send(sel("drain"))
	}

	bar.Send(sel("removeStatusItem:"), item)
	item.Send(sel("release"))
	return nil
}

// load links AppKit and registers the controller class once.
func load() error {
	registerOnce.Do(func() {
		for _, fw := range []string{
			"/System/Library/Frameworks/Foundation.framework/Foundation",
			"/System/Library/Frameworks/AppKit.framework/AppKit",
		} {
			if _, err := purego.Dlopen(fw, purego.RTLD_GLOBAL|purego.RTLD_NOW); err != nil {
				registerErr = fmt.Errorf("loading %s: %w", fw, err)
				return
			}
		}
		ctrlClass, registerErr = objc.RegisterClass("VaultSSHAgentMenuController", objc.GetClass("NSObject"),
			[]*objc.Protocol{objc.GetProtocol("NSMenuDelegate")}, nil,
			[]objc.MethodDef{
				{Cmd: sel("menuNeedsUpdate:"), Fn: menuNeedsUpdate},
				{Cmd: sel("itemClicked:"), Fn: itemClicked},
			})
	})
	return registerErr
}

func menuNeedsUpdate(self objc.ID, _ objc.SEL, menu objc.ID) {
	c := current
	if c == nil {
		return
	}
	menu.Send(sel("removeAllItems"))
	c.actions = c.actions[:0]
	for _, it := range c.model.Items() {
		c.add(self, menu, it)
	}
}

func itemClicked(_ objc.ID, _ objc.SEL, sender objc.ID) {
	c := current
	if c == nil {
		return
	}
	tag := objc.Send[int](sender, sel("tag"))
	if tag >= 0 && tag < len(c.actions) {
		go c.actions[tag]() // never block the UI thread
	}
}

func (c *controller) add(target, menu objc.ID, it Item) {
	if it.Separator {
		menu.Send(sel("addItem:"), objc.ID(objc.GetClass("NSMenuItem")).Send(sel("separatorItem")))
		return
	}
	var action objc.SEL
	if it.Action != nil {
		action = sel("itemClicked:")
	}
	mi := objc.ID(objc.GetClass("NSMenuItem")).Send(sel("alloc")).
		Send(sel("initWithTitle:action:keyEquivalent:"), nsString(it.Title), action, nsString(""))
	if it.Action != nil {
		mi.Send(sel("setTarget:"), target)
		mi.Send(sel("setTag:"), len(c.actions))
		c.actions = append(c.actions, it.Action)
	}
	mi.Send(sel("setEnabled:"), it.Action != nil && !it.Disabled)
	if it.Indent > 0 {
		mi.Send(sel("setIndentationLevel:"), it.Indent)
	}
	if len(it.Submenu) > 0 {
		sub := objc.ID(objc.GetClass("NSMenu")).Send(sel("alloc")).Send(sel("initWithTitle:"), nsString(it.Title))
		sub.Send(sel("setAutoenablesItems:"), false)
		for _, s := range it.Submenu {
			c.add(target, sub, s)
		}
		mi.Send(sel("setSubmenu:"), sub)
		mi.Send(sel("setEnabled:"), true)
		sub.Send(sel("release"))
	}
	menu.Send(sel("addItem:"), mi)
	mi.Send(sel("release")) // the menu retains it
}

// nsString returns an autoreleased NSString.
func nsString(s string) objc.ID {
	b := append([]byte(s), 0)
	return objc.ID(objc.GetClass("NSString")).Send(sel("stringWithUTF8String:"), &b[0])
}

// defaultRunLoopMode reads Foundation's NSDefaultRunLoopMode constant.
func defaultRunLoopMode() objc.ID {
	fw, err := purego.Dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", purego.RTLD_GLOBAL|purego.RTLD_NOW)
	if err == nil {
		if addr, err := purego.Dlsym(fw, "NSDefaultRunLoopMode"); err == nil && addr != 0 {
			return **(**objc.ID)(unsafe.Pointer(&addr))
		}
	}
	return nsString("kCFRunLoopDefaultMode")
}
