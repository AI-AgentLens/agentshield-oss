//go:build windows

package logger

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestAuditLogger_SlowLockHolderKeepsChain (#5387): one writer holds the lock
// for 150 ms between reading the chain head and appending, with five more
// queued behind it. At the 100 ms budget all five gave up and appended to the
// head the holder had already read, so the chain broke at its entry. 150 ms
// is past that budget and leaves 350 ms of this one for a slow CI host.
//
// A host that needs longer than the budget for the whole exchange makes the
// writers give up by design, so a chain broken there says nothing about the
// lock and the exchange is run again. The limit is written out: tied to
// lockWaitBudget, a budget cut back to 100 ms would excuse itself.
func TestAuditLogger_SlowLockHolderKeepsChain(t *testing.T) {
	const slowHost, attempts = 500 * time.Millisecond, 10
	for range attempts {
		problem, took := slowLockHolderExchange(t)
		if problem == "" {
			return
		}
		if took < slowHost {
			t.Fatalf("%s (the exchange took %s)", problem, took)
		}
		t.Logf("host too slow to tell: the exchange took %s", took)
	}
	t.Skipf("all %d exchanges took longer than %s on this host", attempts, slowHost)
}

// slowLockHolderExchange runs the exchange once on a new log. It returns what
// is wrong with the chain, or "", and how long the writers were at it.
func slowLockHolderExchange(t *testing.T) (problem string, took time.Duration) {
	t.Helper()
	const hold, waiters = 150 * time.Millisecond, 5
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	holder, err := New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	logEvents(t, holder, 2, "echo seed")

	queued := make([]*AuditLogger, waiters)
	for i := range queued {
		if queued[i], err = New(logPath); err != nil {
			t.Fatal(err)
		}
	}

	release, timedOut := lockFile(holder.lockFd)
	if timedOut {
		t.Fatal("the fixture could not take the audit lock")
	}
	holder.resyncHead()
	begin := time.Now()
	var started, done sync.WaitGroup
	for _, lg := range queued {
		started.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			started.Done()
			if err := lg.Log(AuditEvent{Timestamp: "t", Command: "echo queued", Decision: "ALLOW", Mode: "enforce"}); err != nil {
				t.Error(err)
			}
			_ = lg.Close()
		}()
	}
	started.Wait()
	time.Sleep(hold)
	// What logLinkedRedacted does after resyncHead, by hand because it would
	// take the lock itself.
	entry := ChainedEvent{AuditEvent: AuditEvent{Timestamp: "t", Command: "echo holder", Decision: "ALLOW", Mode: "enforce"}, PrevHash: holder.prevHash}
	entry.EntryHash = ComputeEntryHash(entry)
	line, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.file.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	release()
	done.Wait()
	took = time.Since(begin)

	r := VerifyChain(logPath)
	if r.State != ChainStateVerified || r.Entries != 2+1+waiters {
		problem = fmt.Sprintf("chain %q with %d entries, want verified with %d: %s", r.State, r.Entries, 2+1+waiters, r.Message)
	}
	return problem, took
}
