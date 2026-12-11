package main

import "runtime"

// AppKit must run on the process's main thread. Locking here, during
// package initialisation, keeps the main goroutine on that thread so
// serve can run the menu bar item's event loop.
func init() { runtime.LockOSThread() }
