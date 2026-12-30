package logger

import (
	"os"
	"path/filepath"
	"testing"
)

// holdLock takes the audit lock as a sibling process would and keeps it, so a
// writer that logs before release waits out lockWaitBudget: a stalled
// agentshield process as every other one sees it.
func holdLock(t *testing.T, logPath string) (release func()) {
	t.Helper()
	stalled, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stalled.Close() })
	release, timedOut := lockFile(stalled.lockFd)
	if timedOut {
		t.Fatal("the fixture could not take the audit lock")
	}
	return release
}

// TestAuditLogger_LockTimeoutNeverRotates (#5387): a writer that gives up on
// the lock appends without it, but must not rotate without it. The rename it
// would make can land after the lock holder's own rotation and replace the
// generation that one just moved to <path>.1.
func TestAuditLogger_LockTimeoutNeverRotates(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	seedLogAtThreshold(t, logPath, 5) // the next write decides it needs to rotate
	const kept = "the generation already rotated out\n"
	if err := os.WriteFile(logPath+rotatedSuffix, []byte(kept), 0o600); err != nil {
		t.Fatal(err)
	}
	late, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = late.Close() }()

	release := holdLock(t, logPath)
	logEvents(t, late, 1, "echo late")
	release()

	if got, err := os.ReadFile(logPath + rotatedSuffix); err != nil || string(got) != kept {
		t.Errorf("a writer without the lock replaced %s (read error: %v)", rotatedSuffix, err)
	}
	if seeds, own := countLines(t, logPath, "echo seed"), countLines(t, logPath, "echo late"); seeds != 5 || own != 1 {
		t.Errorf("live log holds %d of 5 seed entries and %d of 1 late entry", seeds, own)
	}

	// Suspended for that one write only: the next locked write rotates.
	logEvents(t, late, 1, "echo after")
	if n := countLines(t, logPath+rotatedSuffix, "echo seed"); n != 5 {
		t.Errorf("the next write with the lock did not rotate: %s holds %d of 5 seed entries", rotatedSuffix, n)
	}
	if r := VerifyChain(logPath); r.State != ChainStateVerified {
		t.Errorf("chain %q: %s", r.State, r.Message)
	}
}

// TestAuditLogger_LockTimeoutEntrySurvivesTwoRotations (#5387): the writer
// that timed out holds a descriptor siblings can rotate away under it. Two
// rotations unlink that file, so an append to it reaches no log at all, and
// the event has to be appended again to the live one.
func TestAuditLogger_LockTimeoutEntrySurvivesTwoRotations(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	seedLogAtThreshold(t, logPath, 5)
	late, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = late.Close() }()
	sibling, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sibling.Close() }()

	release := holdLock(t, logPath)
	ran := false
	afterDegradedFollow = func() {
		ran = true
		release() // the stall ends while late is between its checks and its write
		maxLogBytes = 1
		logEvents(t, sibling, 2, "echo sibling")
		maxLogBytes = 1 << 30
	}
	defer func() { afterDegradedFollow = nil }()

	link, err := late.LogLinked(AuditEvent{Timestamp: "t", Command: "echo late", Decision: "ALLOW", Mode: "enforce"})
	afterDegradedFollow = nil
	if !ran {
		t.Fatal("the timed-out writer did not take the lockless path")
	}
	if err != nil || link == nil {
		t.Fatalf("LogLinked: link %v, err %v", link, err)
	}
	if n := countLines(t, logPath, "echo late") + countLines(t, logPath+rotatedSuffix, "echo late"); n != 1 {
		t.Errorf("the late entry is on disk %d times, want 1", n)
	}
	if r := VerifyChain(logPath); r.State != ChainStateVerified {
		t.Errorf("chain %q: %s", r.State, r.Message)
	}
}
