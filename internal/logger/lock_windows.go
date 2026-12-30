//go:build windows

package logger

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/winlock"
)

// lockWaitBudget is five times unix's (Gary, 2026-11-28, #5086). On Windows
// one writer can hold the lock past 100 ms with nothing wrong: on the CI host
// under load, every writer queued behind such a hold gave up at the same
// moment, they all appended to the same chain head, and the chain read as
// broken (#5387). The wait costs time only while another process holds the
// lock.
const lockWaitBudget = 500 * time.Millisecond

// lockFile is lock_unix.go's contract on a LockFileEx lock: wait at most
// lockWaitBudget, then append unlocked rather than stall the agent.
func lockFile(f *os.File) (release func(), timedOut bool) {
	if f == nil {
		return func() {}, false
	}
	deadline := time.Now().Add(lockWaitBudget)

	for {
		err := winlock.TryLock(f)
		switch {
		case err == nil:
			return func() { _ = winlock.Unlock(f) }, false
		case errors.Is(err, winlock.ErrBusy):
			if time.Now().After(deadline) {
				fmt.Fprintf(os.Stderr,
					"[AgentShield] warning: audit log lock busy for %s; appending unlocked (hash chain may show a break)\n",
					lockWaitBudget)
				return func() {}, true
			}
			time.Sleep(lockRetryBackoff)
		default:
			return func() {}, false
		}
	}
}
