//go:build unix

package logger

import (
	"path/filepath"
	"testing"
)

// TestAuditLogger_NoFlockStillRotates (#5387): on a filesystem without
// advisory locks nobody holds the lock, so the writer must not read the error
// as a timeout. If it did, rotation would stop there for good. A closed
// descriptor stands in for that filesystem: flock fails with an error that is
// neither EINTR nor EWOULDBLOCK, on macOS and Linux alike.
func TestAuditLogger_NoFlockStillRotates(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	seedLogAtThreshold(t, logPath, 5) // the next write decides it needs to rotate
	l, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := l.lockFd.Close(); err != nil {
		t.Fatal(err)
	}
	if _, timedOut := lockFile(l.lockFd); timedOut {
		t.Error("an flock error that is not contention was reported as a timeout")
	}

	logEvents(t, l, 1, "echo after")
	if n := countLines(t, logPath+rotatedSuffix, "echo seed"); n != 5 {
		t.Errorf("the write did not rotate: %s holds %d of 5 seed entries", rotatedSuffix, n)
	}
}
