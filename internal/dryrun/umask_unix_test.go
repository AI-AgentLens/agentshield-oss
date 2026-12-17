//go:build !windows

package dryrun

import "syscall"

// setUmask sets the process umask and returns the previous one, for
// TestRun_TouchesNothing's snapshot.
func setUmask(m int) int { return syscall.Umask(m) }
