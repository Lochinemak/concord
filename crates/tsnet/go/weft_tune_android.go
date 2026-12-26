//go:build android

package main

import "runtime/debug"

func init() {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(128 << 20)
}
