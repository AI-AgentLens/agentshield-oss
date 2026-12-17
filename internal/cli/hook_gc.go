package cli

import (
	"os"
	"runtime/debug"
)

// hookGCPercent is the garbage collector target of the hook process (#5389).
//
// A hook call is a short-lived process that builds the whole engine and
// exits. On the installed pack set that is about 260 MB allocated for a
// one-word command, of which about 100 MB stays in use until the exit. At
// Go's default target (100) the collector runs a dozen cycles over that
// growing heap and frees little of it.
//
// Measured 2026-12-14 on an Apple M1, one whole `agentshield hook` call on
// `ls`, median of 15 interleaved runs: 0.287 s to 0.265 s wall, 0.417 s to
// 0.296 s CPU, peak memory 121 MB to 189 MB. The targets compared, through
// `check --shell-file` on the same command, median of 10:
//
//	target   wall      CPU       peak memory
//	100      0.320 s   0.427 s   122 MB
//	200      0.296 s   0.342 s   149 MB
//	400      0.294 s   0.330 s   195 MB
//	off      0.301 s   0.290 s   296 MB
//
// 400 takes the wall-time gain. Switching the collector off costs another
// 100 MB of peak memory and gains no wall time, and it would leave a command
// that allocates far more than the engine does with no collector at all. At
// 400 the collector still runs, so memory stays bounded by what is in use.
//
// It changes no decision: the collector target is not an input of any
// evaluation. The watchdog still switches the collector off once it has
// answered (stopEvaluation).
const hookGCPercent = 400

// raiseHookGCTarget applies hookGCPercent to this process. An operator's own
// GOGC wins: the Go runtime applied it at start, and it is left as it is.
func raiseHookGCTarget() {
	if os.Getenv("GOGC") != "" {
		return
	}
	debug.SetGCPercent(hookGCPercent)
}
