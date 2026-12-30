package logger

import "time"

// lockRetryBackoff is the pause between attempts on a held audit log lock.
//
// How long a writer keeps trying is lockWaitBudget, set per platform next to
// its lockFile. Losing the lock race must never stall an agent: after the
// budget we give up and append anyway. A chain gap is recoverable evidence; a
// hung hook is not.
const lockRetryBackoff = 2 * time.Millisecond
