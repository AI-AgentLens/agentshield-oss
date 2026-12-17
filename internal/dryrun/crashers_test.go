package dryrun

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"

	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// interpreterCrashers are shapes that panic inside mvdan.cc/sh's own
// interpreter (v3.14.1), not in a handler of ours: two found by FuzzRun
// (`unset ""`, `${0@A$}`), the rest by reading every panic( in interp and
// expand and trying what reaches it. Nothing can recover a panic on a
// goroutine the interpreter started (a pipeline stage, a background job), so
// each is refused before it reaches the interpreter: crashes for a builtin
// call, vet for `[[ -v ]]`, `${x@op}` and a declaration that could make a
// nameref with an empty target. Every one is a FuzzRun seed too.
var interpreterCrashers = []string{
	`unset ""`,
	`unset -v ""`,
	`x=; unset "$x"`,
	`unset "a[1]" ""`,
	`builtin unset ""`,
	// zsh's noglob is "command not found" to the bare interpreter; the
	// harness peels it (#4597), which makes this one ours to refuse.
	`noglob unset ""`,
	`[[ -v "" ]]`,
	`x=; [[ -v $x ]]`,
	`[[ -R "" ]]`,
	`test -v ""`,
	`[ -v "" ]`,
	`test -R ""`,
	`shift -1`,
	`declare -n r=""; echo $r`,
	`x=; declare -n r=$x; echo $r`,
	`f() { local -n r=$1; echo $r; }; f ""`,
	`f=-n; declare $f r=; echo $r`,
	`x="-n r="; declare $x; echo $r`,
	`export -n r=; echo $r`,
	`readonly -n r=; echo $r`,
	`declare -n a=b; declare -n b=; echo $a`,
	`declare -n r= $r`,  // FuzzRun: the use is in the same declaration
	`export \-n r=;0$r`, // FuzzRun: an escaped flag
	`declare -\n r=; echo $r`,
	"+=[", // FuzzRun: the parser reads an assignment to an empty name
	// The parser accepts an operator the expander does not handle (FuzzRun).
	`0${0@A$}`,
	`echo ${x@a$}`,
}

// rawPanics runs src in a bare interpreter on this goroutine and reports
// whether it panicked: the control that says a row is a real crasher.
func rawPanics(src string) (panicked bool) {
	f, err := syntax.NewParser().Parse(strings.NewReader(src), "")
	if err != nil {
		return false
	}
	r, err := interp.New(interp.StdIO(strings.NewReader(""), nil, nil))
	if err != nil {
		return false
	}
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	_ = r.Run(context.Background(), f)
	return false
}

// TestRun_InterpreterCrashersAreRefused: each crasher, run bare, in a
// pipeline's first stage, as a background job, in a command substitution and
// in a function piped to another stage, ends the run on a refusal: no panic,
// no backstop, and the process survives (a panic on the stage's goroutine
// would end this test binary). The control: the bare interpreter panics on
// it. When an upgrade of mvdan.cc/sh fixes one, its control fails: drop the
// row and, once none is left, the guard.
func TestRun_InterpreterCrashersAreRefused(t *testing.T) {
	for _, c := range interpreterCrashers {
		if !rawPanics(c) && !strings.HasPrefix(c, "noglob ") {
			t.Errorf("control: %q no longer panics in the bare interpreter", c)
		}
		if r := Run(c, "/"); r.Stop == "" || isBackstop(r.Stop) {
			t.Errorf("%q: stop %q; want a refusal", c, r.Stop)
		}
		// Elsewhere it is refused, or (a nested shell's text that vet
		// refuses) returned whole without being run: never a panic.
		for _, w := range []string{
			"{ " + c + "\n} | cat",
			"{ " + c + "\n} & wait",
			"x=$(" + c + "\n)",
			"f() { " + c + "\n}; f | cat",
			"echo " + sq(c) + " | bash",
			"eval " + sq(c),
		} {
			if r := Run(w, "/"); isBackstop(r.Stop) {
				t.Errorf("%q: stop %q", w, r.Stop)
			}
		}
	}
	// Negative controls: the same builtins on good operands run.
	for _, c := range []string{
		`x=1; unset x`, `[[ -v HOME ]]`, `test -v HOME`, `set -- a b; shift 1`,
		`declare -n r=HOME; echo $r`, `local -rn r=HOME 2>/dev/null; echo $r`,
		`declare -x A=1 B=$HOME; export C`,
	} {
		if r := Run(c, "/"); r.Stop != "" {
			t.Errorf("control %q: stop %q", c, r.Stop)
		}
	}
	t.Logf("%d crashers, each in 7 positions", len(interpreterCrashers))
}

// TestRun_ScriptRunsOnOneGoroutine is why a panic inside the interpreter
// cannot end the process: every command the script runs, in every pipeline
// stage, job, function, command substitution, eval and nested shell, reaches
// the call handler on one goroutine, the one runWith recovers (serialize).
// The interpreter would start a goroutine for a pipeline's left stage and for
// a job; nothing can recover a panic there. Over a corpus sample and the
// shapes that start goroutines, the handler records which goroutine called
// it: always one per run.
func TestRun_ScriptRunsOnOneGoroutine(t *testing.T) {
	var mu sync.Mutex
	ids := map[string]int{}
	restore := SetHandlerHookForTest(func(string) {
		b := make([]byte, 64)
		b = b[:runtime.Stack(b, false)]
		id := strings.Fields(string(b))[1] // "goroutine N [running]:"
		mu.Lock()
		ids[id]++
		mu.Unlock()
	})
	defer restore()
	shapes := []string{
		"a | b | c | d",
		"a |& b | c",
		"echo " + sq(payload) + " | bash | cat",
		"{ echo x | bash; } | { read y; $y; } &",
		"cat <<EOF | bash\necho $HOME\nEOF",
		"f() { echo z | g; }; f | cat & f",
		"x=$(echo a | cat); echo \"$x\" | sh",
		"eval 'echo e | bash &'",
		"bash -c 'a | b & c | d'",
		"while :; do echo y | cat & done",
		"(echo a; echo b) | while read l; do $l | cat; done",
		"time { sleep 1 | cat; } &",
		"! a | b && c | d || e & f",
	}
	runs, calls := 0, 0
	for _, cmd := range append(shapes, corpusSample(3)...) {
		mu.Lock()
		clear(ids)
		mu.Unlock()
		Run(cmd, "/")
		mu.Lock()
		if len(ids) > 1 {
			t.Errorf("%q: the call handler ran on %d goroutines", cmd, len(ids))
		}
		for _, n := range ids {
			calls += n
		}
		mu.Unlock()
		runs++
	}
	if calls < 1000 {
		t.Fatalf("%d calls over %d runs: the property was not exercised", calls, runs)
	}
	t.Logf("%d runs, %d handler calls, each run on one goroutine", runs, calls)
}

// A panic inside the interpreter that no refusal names (here the pattern
// translation of a bracket expression with a quoted range end, which a
// value computed at run time can spell too) ends the run with Stop "panic",
// in a pipeline stage and in a job too: the process survives. The control:
// the bare interpreter panics on it.
func TestRun_AnUnrefusedInterpreterPanicEndsTheRun(t *testing.T) {
	const c = `case x in ["0-*]") ;; esac`
	if !rawPanics(c) {
		t.Skip("mvdan.cc/sh no longer panics on the shape; pick another")
	}
	for _, w := range []string{c, "{ " + c + "; } | cat", "{ " + c + "; } &", "x=$(" + c + ")", "echo " + sq(c) + " | bash"} {
		if r := Run(w, "/"); r.Stop != "panic" && !strings.HasPrefix(w, "echo '") {
			t.Errorf("%q: stop %q; want panic", w, r.Stop)
		}
	}
}

// isBackstop reports a stop no budget or refusal made: a panic, or a
// backstop.
func isBackstop(stop string) bool {
	switch stop {
	case "panic", "hang", "time budget", "memory backstop", "goroutine backstop":
		return true
	}
	return false
}
