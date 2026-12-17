//go:build !windows

package dryrun

import "syscall"

// Sys is what the interpreter's ownership tests (`[ -O f ]`, `[ -G f ]`)
// read: they assert *syscall.Stat_t without checking, so nil would panic.
func (fakeDir) Sys() any { return &syscall.Stat_t{} }
