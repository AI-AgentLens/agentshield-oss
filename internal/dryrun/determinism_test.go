package dryrun

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
)

// corpusSample is every k-th command of the analyzer's accuracy corpus,
// plus the #3798 gap shapes around a payload: deterministic.
func corpusSample(k int) []string {
	var out []string
	for i, tc := range testdata.AllTestCases() {
		if i%k == 0 && strings.TrimSpace(tc.Command) != "" {
			out = append(out, tc.Command)
		}
	}
	for _, tail := range []string{"$SHELL", "${SHELL:-bash}", "$0", "$(echo bash)", "builtin . /dev/stdin",
		"eval . /dev/stdin", "{ read -r c; $c; }", "{ mapfile -t a; ${a[0]}; }", "while read -r l; do $l; done"} {
		out = append(out, "echo "+sq(payload)+" | "+tail)
	}
	return out
}

// TestRun_DeterministicUnderConcurrency is shield-server's case: many
// evaluations at once in one process, while something else allocates hard.
// With bounds read from process-wide counters a busy server silently lost
// readings; with the run's own budgets every run finds exactly what it finds
// alone. 48 goroutines dry-run the same sample beside an allocation hog, and
// every Result's texts equal the serial run's.
//
// One exception, counted and capped: a run that ended on a backstop. The
// wall clock (Backstop, the hang watchdog) and the live heap (BackstopHeap)
// are read from the machine and the process, so by construction a starved
// machine can trip them, and that run then keeps the command's as-written
// decision. Measured 2026-12-13: 1 of 49,632 runs on a loaded CI machine
// (memory backstop); with 12 copies of this test sharing 8 cores, at most 4
// per copy (time budget, hang, memory backstop). A run that differs for any
// other reason (a budget, a refusal, a panic) fails the test, and so do
// more backstop stops than maxBackstopped: that many would mean a backstop
// sits inside what a busy server reaches.
func TestRun_DeterministicUnderConcurrency(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a corpus sample 48 times over")
	}
	sample := corpusSample(7)
	serial := make([][]Text, len(sample))
	for i, c := range sample {
		serial[i] = Run(c, "/").Texts
	}
	var stop atomic.Bool
	var hog sync.WaitGroup
	for h := 0; h < 2; h++ {
		hog.Add(1)
		go func() { // allocate about as fast as the runtime lets one goroutine
			defer hog.Done()
			var keep [][]byte
			for !stop.Load() {
				keep = append(keep, make([]byte, 1<<20))
				if len(keep) > 64 {
					keep = keep[:0]
				}
			}
		}()
	}
	const workers = 48
	const maxBackstopped = 10 // of len(sample) × workers runs (about 50,000)
	var mismatches, backstopped atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for j := range sample {
				i := (j + w*len(sample)/workers) % len(sample) // each worker starts elsewhere
				r := Run(sample[i], "/")
				got := r.Texts
				if !reflect.DeepEqual(got, serial[i]) {
					if r.Stop != "panic" && isBackstop(r.Stop) {
						backstopped.Add(1)
						continue
					}
					if mismatches.Add(1) <= 5 {
						t.Errorf("worker %d, command %d: %d texts under load (stop %q), %d alone", w, i, len(got), r.Stop, len(serial[i]))
					}
				}
			}
		}(w)
	}
	wg.Wait()
	stop.Store(true)
	hog.Wait()
	found := 0
	for _, s := range serial {
		if len(s) > 0 {
			found++
		}
	}
	t.Logf("%d commands × %d workers beside an allocation hog: %d mismatches, %d runs ended on a backstop (at most %d); %d commands have texts",
		len(sample), workers, mismatches.Load(), backstopped.Load(), maxBackstopped, found)
	if n := backstopped.Load(); n > maxBackstopped {
		t.Errorf("%d runs ended on a backstop under load, more than %d: a backstop is within reach of a busy process", n, maxBackstopped)
	}
	if found < 9 {
		t.Fatalf("only %d sample commands have texts: the comparison is vacuous", found)
	}
}

// TestRun_HandlerPanicEndsTheRunNotTheProcess: a panic in a handler the
// interpreter calls on a goroutine it started (a pipeline's first stage), or
// on the caller's, ends the run with Stop "panic" and texts found before it
// kept. Without the handler's own recover the test binary would die.
func TestRun_HandlerPanicEndsTheRunNotTheProcess(t *testing.T) {
	restore := SetHandlerHookForTest(func(name string) {
		if name == "zzpanic" {
			panic("handler panic for the test")
		}
	})
	defer restore()
	for _, cmd := range []string{
		"zzpanic | cat",                           // first stage: a goroutine of its own
		"echo x | zzpanic",                        // last stage: the caller's goroutine, in a subshell
		"{ zzpanic; } & wait",                     // a background job
		"cat <<EOF | zzpanic\nx\nEOF",             // beside a here-document's writer
		"bash -c " + sq("echo y | zzpanic | cat"), // a nested shell
	} {
		g0 := runtime.NumGoroutine()
		r := Run(cmd, "/")
		if r.Stop != "panic" {
			t.Errorf("%q: stop %q; want panic", cmd, r.Stop)
		}
		for i := 0; i < 200 && runtime.NumGoroutine() > g0; i++ {
			runtime.Gosched()
		}
	}
	// Texts found before the panic are kept.
	r := Run("bash -c "+sq(payload)+"; zzpanic | cat", "/")
	if r.Stop != "panic" || len(r.Texts) != 1 || r.Texts[0].Text != payload {
		t.Errorf("stop %q, texts %+v; want the -c text kept and stop panic", r.Stop, r.Texts)
	}
	// The control: without the hook the same command runs to its end.
	restore()
	if r := Run("zzpanic | cat", "/"); r.Stop != "" {
		t.Errorf("control: stop %q", r.Stop)
	}
}

// TestRun_AHandlerThatBlocksDoesNotHoldTheCaller: a run that ignores its
// context (here a handler that never returns, on the caller's goroutine and
// on one the interpreter started) answers the caller at the wall-clock
// backstop plus hangGrace, with Stop "hang" and the texts found before it.
func TestRun_AHandlerThatBlocksDoesNotHoldTheCaller(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	restore := SetHandlerHookForTest(func(name string) {
		if name == "zzblock" {
			<-release
		}
	})
	defer restore()
	const backstop = 50 * time.Millisecond
	for _, cmd := range []string{
		"bash -c " + sq(payload) + "; zzblock",
		"bash -c " + sq(payload) + "; zzblock | cat",
		"bash -c " + sq(payload) + "; { zzblock; } & wait",
	} {
		start := time.Now()
		r := runWith(context.Background(), cmd, "/", backstop)
		took := time.Since(start)
		if r.Stop != "hang" || len(r.Texts) != 1 || r.Texts[0].Text != payload {
			t.Errorf("%q: stop %q, texts %+v; want stop hang and the -c text", cmd, r.Stop, r.Texts)
		}
		if took > backstop+hangGrace+time.Second {
			t.Errorf("%q: the caller waited %v; want about %v", cmd, took, backstop+hangGrace)
		}
	}
	// The control: the same runs without the hook end on their own.
	restore()
	if r := runWith(context.Background(), "bash -c "+sq(payload)+"; zzblock | cat", "/", backstop); r.Stop != "" || len(r.Texts) != 1 {
		t.Errorf("control: stop %q, %d texts", r.Stop, len(r.Texts))
	}
}

// TestRun_StepsOfRealRuns measures what MaxSteps and MaxWork are picked
// from: the most steps and work any run that ends on its own takes, over the
// whole accuracy corpus, and over the audit logs named by DRYRUN_AUDIT
// (comma-separated, rows whose source ends in -hook) when set. It prints
// counts only. It fails when a run that ends on its own comes within a
// quarter of a budget, so a new corpus shape that needs more is seen here
// first.
func TestRun_StepsOfRealRuns(t *testing.T) {
	var cmds []string
	for _, tc := range testdata.AllTestCases() {
		cmds = append(cmds, tc.Command)
	}
	corpus := len(cmds)
	if paths := os.Getenv("DRYRUN_AUDIT"); paths != "" {
		seen := map[string]bool{}
		for _, p := range strings.Split(paths, ",") {
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 1<<20), 64<<20)
			for sc.Scan() {
				var r struct{ Command, Source string }
				if json.Unmarshal(sc.Bytes(), &r) == nil && r.Command != "" && strings.HasSuffix(r.Source, "-hook") && !seen[r.Command] {
					seen[r.Command] = true
					cmds = append(cmds, r.Command)
				}
			}
			f.Close()
		}
	}
	report := func(label string, list []string) (maxSteps, maxWork, maxPat int) {
		var steps []int
		stops := map[string]int{}
		for _, c := range list {
			r := Run(c, "/")
			if r.Stop != "" {
				stops[r.Stop]++
				continue
			}
			steps = append(steps, r.Steps)
			if r.Steps > maxSteps {
				maxSteps = r.Steps
			}
			if r.Work > maxWork {
				maxWork = r.Work
			}
			maxPat = max(maxPat, r.Patterns)
		}
		sort.Ints(steps)
		p := func(q int) int {
			if len(steps) == 0 {
				return 0
			}
			return steps[(len(steps)-1)*q/100]
		}
		t.Logf("%s: %d runs, %d end on their own: steps p50 %d p99 %d max %d, work max %d KiB, patterns max %d bytes; early stops %v",
			label, len(list), len(steps), p(50), p(99), maxSteps, maxWork>>10, maxPat, fmt.Sprint(stops))
		return maxSteps, maxWork, maxPat
	}
	ms, mw, mp := report("accuracy corpus", cmds[:corpus])
	if len(cmds) > corpus {
		ts, tw, tp := report("audit-log traffic", cmds[corpus:])
		ms, mw, mp = max(ms, ts), max(mw, tw), max(mp, tp)
	}
	if ms*4 > MaxSteps || mw*4 > MaxWork || mp*4 > MaxPatternBytes {
		t.Errorf("a run that ends on its own took %d steps, %d KiB of work and %d pattern bytes: within a quarter of MaxSteps %d, MaxWork %d KiB or MaxPatternBytes %d", ms, mw>>10, mp, MaxSteps, MaxWork>>10, MaxPatternBytes)
	}
}

// TestRun_HeapBackstopFires: the heap backstop reads the live heap as of the
// last collection, and a run whose live memory grows past it stops on it.
// The backstop is lowered to 256 KiB; the run keeps 1 MiB live (inside
// MaxWork) and collects first (the hook), so the metric is fresh.
// The control, at the real backstop, ends on its own.
func TestRun_HeapBackstopFires(t *testing.T) {
	defer SetHandlerHookForTest(func(name string) {
		if name == "zzgc" {
			runtime.GC()
		}
	})()
	// The heap is read at most every memCheckEvery: a short loop after the
	// collection passes that.
	cmd := `x=a; while [ ${#x} -lt 300000 ]; do x=$x$x; done; y=$x; zzgc; i=0; while [ $i -lt 2000 ]; do i=$((i+1)); done`
	if r := Run(cmd, "/"); r.Stop != "" {
		t.Fatalf("control: stop %q", r.Stop)
	}
	defer setHeapBackstopForTest(256 << 10)()
	runtime.GC() // a fresh baseline: the run's start reads the last collection
	if r := Run(cmd, "/"); r.Stop != "memory backstop" {
		t.Errorf("stop %q; want the heap backstop", r.Stop)
	}
}
