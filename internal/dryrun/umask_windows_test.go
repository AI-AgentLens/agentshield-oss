//go:build windows

package dryrun

// setUmask: Windows has no umask, and Run interprets nothing there
// (sys_windows.go). The Windows build gate (#4717) vets the test files.
func setUmask(int) int { return 0 }
