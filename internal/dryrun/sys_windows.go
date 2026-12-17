//go:build windows

package dryrun

// Sys is unused on Windows: Run does not interpret anything there.
func (fakeDir) Sys() any { return nil }
