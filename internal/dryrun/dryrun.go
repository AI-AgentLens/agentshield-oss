// Package dryrun interprets a shell command without running any of it, and
// reports the text the command would hand to a shell, and the commands whose
// name it computes at run time (#3798).
//
// It is the harness behind policy.Engine.EvaluateDryRun, the outermost
// reading layer. It decides nothing: it returns texts, and the engine judges
// each one with the rules it judges any command with.
//
// # How nothing runs
//
// The command is interpreted by mvdan.cc/sh/v3/interp, the interpreter of the
// parser Shield already uses, with every handler through which a script
// reaches the system replaced:
//
//   - exec: never calls the next handler, so no program starts. A shell it
//     would have started is read here instead (its -c text or its stdin),
//     and any other program prints one Unknown line.
//   - open: a file reads as one Unknown line (a device reads empty, and
//     /dev/stdin the bytes on stdin). Nothing on disk is created, truncated
//     or appended to: what a write would put in a file is kept in the run's
//     memory and read only by a side reading (files.go, #5444).
//   - stat, readdir, access: fakes. Every path "exists" as a directory, so cd
//     succeeds and nothing on disk is read.
//   - the environment is fixed (Env), so no variable of this process leaks in.
//
// Unknown, not empty: data the run cannot know must not read as empty, or
// `echo "rm -rf /$(cat dir)" | bash` would read as `rm -rf /`. And the last
// stage of a pipeline runs in a subshell, as in bash (serialize).
//
// What the interpreter still does itself, read off mvdan.cc/sh v3.14.1:
// os.Pipe for here-documents and stdin (in-process pipes, no file; a
// pipeline's pipe is the session's own, in memory: serialize); read-only
// lookups (os.Stat of the working directory when the runner
// starts, the PATH search of `command -v`, `type` and `source`,
// filepath.EvalSymlinks for `pwd -P`); and, for process substitution, a FIFO
// it creates under $TMPDIR and opens directly, bypassing the open handler.
// Process substitution is refused before anything runs (vet), and $TMPDIR
// names a path under /dev/null, which can never be a directory, so even text
// the interpreter parses on its own (eval, source, trap) cannot create one,
// nor reach the open handler's one bypass (a path in $TMPDIR with the FIFO
// prefix). TestRun_TouchesNothing pins this with a real-bash positive control.
//
// # Parse sites
//
// Every text the interpreter parses is the printed form of a session.parse
// result (vetted, serialized, instrumented), or the run stops before it is
// parsed: the command, a nested shell's text, and the five places interp
// parses at run time (eval, source, trap, alias, an unset subscript), each
// gated in session.call or open. mvdanSites (parsesites_test.go) lists the
// sites and every goroutine interp starts, and a ratchet re-derives it from
// the module source.
//
// # Bounds
//
// Everything here is bounded, and a bound that is hit ends the run early. The
// texts found before that point are still returned: each was proven to reach
// its program before the run stopped; nothing found after it is. See the
// constants below, and vet for the constructs refused before they run.
//
// The budgets are counted on the run itself, so a command stops at the same
// place whatever else the process is doing (TestRun_DeterministicUnderConcurrency).
// The wall clock, the heap and the goroutine count are backstops set far
// above what a run inside the budgets reaches (TestRun_RunawaysEndOnABudget).
// The interpreter runs on a goroutine of its own and the caller waits for it
// at most Backstop plus hangGrace. A panic in a handler, on any goroutine,
// ends the run (session.recovered); the result is then what was found
// before it.
package dryrun

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The bounds of one run. Every one ends the run, never in an error the
// caller has to handle: Result.Stop names it.
//
// The budgets are counted on the run itself (account.go), so a command stops
// at the same place whatever else the process is doing: MaxSteps, MaxWork,
// MaxVarBytes, MaxLaunches, MaxCalls and the byte caps. The three backstops
// (wall clock, the process's heap, its goroutine count) are set
// well above anything a run inside the budgets reaches
// (TestRun_RunawaysEndOnABudget): they fire only on a bug.
const (
	// MaxSteps is the number of statements and calls one run starts, the
	// accounting calls included. It is the bound that ends a loop that
	// does not end. Picked from measurement (TestRun_StepsOfRealRuns,
	// 2026-12-12): of the runs that end on their own, the accuracy corpus's
	// most is 1,526 steps and 7,806 real hook commands' most is 19,998 (a
	// bounded polling loop); about six times that.
	MaxSteps = 128000
	// MaxWork is the bytes one run materializes: every call's arguments,
	// every value an assignment stores, every byte read from a pipe. Real
	// hook commands that end on their own use at most 835 KiB, counting
	// fieldCost per word and the reads instrument charges (account.go).
	MaxWork = 8 << 20
	// fieldCost is what each word of a call, and each element of an array,
	// costs in work on top of its bytes: a word is a string the interpreter
	// allocates and copies, and an empty one costs that too. Without it a
	// recursion whose arguments double (`f() f x $* $*`) made millions of
	// empty words inside MaxWork and reached the backstop (FuzzRun).
	fieldCost = 64
	// MaxVarBytes is the size of one variable's value.
	MaxVarBytes = 2 << 20
	// MaxLaunches is the number of goroutines one run starts: pipeline
	// stages and background jobs, each holding a pipe.
	MaxLaunches = 256
	// MaxFunctionCalls is the number of calls to the script's own functions:
	// each level of a recursion makes the interpreter's variable lookups
	// longer, so a step there costs more than a step elsewhere.
	MaxFunctionCalls = 1000
	// MaxInterpreted is the number of texts the run hands the interpreter to
	// parse on its own (eval, trap, `source /dev/stdin`): each is parsed,
	// vetted, instrumented and printed back first.
	MaxInterpreted = 256
	// MaxPatternBytes is the bytes of patterns, and of strings matched
	// against them, the run's statements may use in all: the interpreter
	// compiles a pattern every time a statement matches it (account.go).
	// Real hook commands that end on their own use at most 459 bytes, the
	// accuracy corpus 9 (TestRun_StepsOfRealRuns, 2026-12-12); a loop at the
	// budget ends in about 40 ms.
	MaxPatternBytes = 128 << 10
	// Backstop is the wall-clock time one run may take, parse included.
	// A backstop: a run inside the budgets ends long before it
	// (TestRun_RunawaysEndOnABudget logs the slowest).
	Backstop = 2 * time.Second
	// MaxCalls is the number of simple commands (builtins included) one run
	// records before it stops.
	MaxCalls = 10000
	// MaxDepth is how many shells deep a run interprets: the command, a shell
	// it starts, and a shell that one starts.
	MaxDepth = 3
	// MaxStdin is how much of its stdin a shell, or `source /dev/stdin`, is
	// read for.
	MaxStdin = 64 << 10
	// MaxTexts is the number of texts one run returns.
	MaxTexts = 8
	// MaxTextBytes is the size of one returned text, and of any text the
	// interpreter is allowed to parse on its own (eval, source, trap).
	MaxTextBytes = 64 << 10
	// MaxScriptBytes is the size of a command the run interprets at all.
	MaxScriptBytes = 256 << 10
	// BackstopHeap is how much the process's live heap may grow while one
	// run lasts. A backstop: it is read from the process, so another
	// goroutine's memory counts too, and it is set far above what a run
	// inside the budgets allocates in all. The live heap as of the last
	// collection (/gc/heap/live:bytes): neither the allocation counter nor
	// the heap with its unswept garbage, which a neighbour that allocates
	// fast and keeps little (a busy shield-server) moves by gigabytes when
	// the collector falls behind (make check, under load, stopped 5 runs of
	// TestRun_DeterministicUnderConcurrency on it). Live memory is what runs
	// a process out of memory.
	BackstopHeap = 1 << 30
	// BackstopGoroutines is how many more goroutines than at its start the
	// process may have while one run lasts. A backstop, process-wide too.
	BackstopGoroutines = 4096

	// maxFiles is the number of paths one run keeps what it wrote into
	// (#5444), and maxSideReadings the number of written files run that it
	// queues for a side reading (files.go). Past either, a write or a run is
	// not kept, and reads as before #5444. What one file holds is at most
	// MaxTextBytes; past it, the file is not known.
	maxFiles        = 64
	maxSideReadings = 64
	// maxCopyBytes is what the programs files.go models (copier: a printf
	// program's width, what cat and tee read) may materialize in one run.
	// It is their own count, never the run's work: before #5444 those
	// programs printed one Unknown line and spent nothing, so a charge on
	// the run's budgets could stop the run before a text it found then
	// (#5459 review, C2 and C3). Past it the copier models nothing more:
	// those programs print one Unknown line again, and the run goes on.
	maxCopyBytes = MaxWork

	// maxPipes is the number of pipeline operators in one parsed text.
	maxPipes = 64
	// maxChainOps bounds `|`, `||`, `&&` in one parsed text, so the
	// interpreter's recursion over a chain stays shallow (#4778).
	maxChainOps = 1024
	// maxExpansions is the number of expansions ($x, $(…), $((…))) one
	// statement may perform, a word inside a brace expansion counting once
	// per field. One statement can copy each expanded value once per
	// expansion, so this times MaxVarBytes bounds what a statement allocates
	// before the run's next check sees it.
	maxExpansions = 8
	// maxBraceFields is the number of words brace expansion may produce in
	// one statement.
	maxBraceFields = 4096
	// maxPrintfBytes bounds what one printf may write: a width costs no text.
	maxPrintfBytes = 1 << 20
	// memCheckEvery is how often, at most, the memory bound is read.
	memCheckEvery = 50 * time.Microsecond
)

// Reach is how a recovered text reached the program that runs it.
type Reach int

const (
	// ShellStdin: a shell read the text from its stdin as its script.
	ShellStdin Reach = iota + 1
	// ShellArg: the text is a shell's -c argument.
	ShellArg
	// Eval: the text is eval's arguments, joined.
	Eval
	// SourceStdin: source (or .) read the text from /dev/stdin.
	SourceStdin
	// RunTimeName: the text is a command whose name was computed at run time
	// ($c, ${a[0]}, $(…)), written back as a command line.
	RunTimeName
	// CarrierArg: a program hands the text to a shell, as the engine's
	// carrier readers know them (osascript's `do shell script`, man's pager
	// option, env's split string, watch: shellparse.ShellSourceArgValue).
	CarrierArg
	// ShellFile: a shell ran a file this run wrote earlier (#5444): `bash
	// FILE`, `sh FILE`, `bash < FILE`, or `./FILE` with a #! line naming a
	// sh-family shell or none. A side reading (files.go).
	ShellFile
	// SourceFile: source (or .) read a file this run wrote earlier (#5444).
	// A side reading (files.go).
	SourceFile
	// TrapBody: the text is what trap runs when its signal comes (#5547).
	// Read after the written files (files.go).
	TrapBody
	// SubstitutedProgram: the program a shell or eval gets is, in whole or in
	// part, what `$(cat <<EOF …)` prints (shellparse.ShellPrograms, #5590).
	// Not the reach of any text Run returns.
	SubstitutedProgram
	// LiteralProgram: the program a shell or eval gets is written out in the
	// command, and the run did not reach the call (shellparse.ShellPrograms,
	// #5555). Not the reach of any text Run returns.
	LiteralProgram
	// ComputedArgs: a command whose arguments the run computed (Operands). Not
	// the reach of any text Run returns.
	ComputedArgs
)

// Text is one text the run proved would reach a program that runs it.
type Text struct {
	Text  string
	Reach Reach
	// Named says how the program was named when its name was computed at run
	// time ("$SHELL", "$0", "a command substitution", …), "" when the name was
	// a literal word.
	Named string
}

// Describe says how the text reached its program, for a note on the audit
// record. It never quotes the text, which can carry secrets: it is built from
// a fixed vocabulary and, at most, a variable's name.
func (t Text) Describe() string {
	named := ""
	if t.Named != "" {
		named = " named by " + t.Named
	}
	switch t.Reach {
	case ShellStdin:
		return "stdin reached a shell" + named
	case ShellArg:
		return "a -c argument reached a shell" + named
	case Eval:
		return "the arguments of eval" + named
	case SourceStdin:
		return "stdin reached source" + named
	case CarrierArg:
		return "a program's argument reached a shell" + named
	case ShellFile:
		return "a file the command wrote reached a shell" + named
	case SourceFile:
		return "a file the command wrote reached source"
	case TrapBody:
		return "the command a trap runs"
	case SubstitutedProgram:
		return "a here-document printed by a substitution reached a shell"
	case LiteralProgram:
		return "a program written out for a shell"
	case ComputedArgs:
		return "a program's arguments computed at run time"
	case RunTimeName:
		if named == "" {
			return "a command named at run time"
		}
		return "a command named at run time by " + t.Named
	}
	return "unknown"
}

// Result is what one run found.
type Result struct {
	// Texts are the texts found, without duplicates and without the command
	// itself: the run's own, sorted, then its side readings' (files.go),
	// sorted, so a side reading is judged after every text the run found
	// without it.
	Texts []Text
	// Traps are the commands the run's traps would run, then what cat and tee
	// copied into a shell's stdin (pipeBuf.copied), and the texts found by
	// interpreting those, sorted (#5547). Not in Texts, so that the engine
	// judges them after everything else and out of a budget of their own.
	Traps []Text
	// Stop is why the run ended early, "" when it ran to its end. Texts found
	// before the stop are kept.
	Stop string
	// Side is how many of Texts, at the end, its side readings found
	// (files.go, #5444): Texts[:len(Texts)-Side] are the texts the run found
	// without them. The engine judges those as it did before #5444 (ADR-006's
	// amplification check included) and only then the side texts.
	Side int
	// Steps, Work and Patterns are what the run used of MaxSteps, MaxWork
	// and MaxPatternBytes.
	Steps, Work, Patterns int
	// operands are the command lines of an operand run (Operands), else nil.
	operands []string
}

// Env is the fixed environment of a run. HOME is "~" so that tilde and $HOME
// expansion keep the spelling the rules are written against. TMPDIR is a path
// under /dev/null, which cannot be a directory: the interpreter puts the
// FIFOs of process substitution there and opens them without the open
// handler, so they must fail.
var Env = []string{
	"HOME=~", "SHELL=/bin/bash", "PATH=/usr/local/bin:/usr/bin:/bin",
	"USER=user", "LOGNAME=user", "TERM=xterm-256color", "LANG=en_US.UTF-8",
	"TMPDIR=" + tmpDir,
}

const tmpDir = "/dev/null/agentshield-dry-run"

// Unknown stands for data the run cannot know: what a program it does not
// model prints, and what a file holds. Empty would be wrong in the
// dangerous direction: `read x </etc/hostname; r${x}m -rf /` and
// `echo "rm -rf /$(cat dir)" | bash` would read as `rm -rf /`.
const Unknown = "agentshield-dry-run-unknown"

// onlyUnknown reports whether text holds nothing but Unknown lines and
// space: what a shell reading such stdin runs is not known, and judging it
// would only cost an evaluation.
func onlyUnknown(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if l := strings.TrimSpace(line); l != "" && l != Unknown {
			return false
		}
	}
	return true
}

// dataBuiltins print, read or test. A run-time-named call to one is not
// returned: it runs nothing.
var dataBuiltins = map[string]bool{
	"echo": true, "printf": true, "read": true, "mapfile": true, "readarray": true,
	":": true, "true": true, "false": true, "test": true, "[": true,
}

// Run interprets script, never running any of it, and returns the texts it
// would hand to a program that runs them. dir is the working directory the
// run starts in ("/" when it is not an absolute path). It never panics.
func Run(script, dir string) Result {
	return runWith(context.Background(), script, dir, Backstop)
}

// runWith is Run with the budget explicit, for tests.
func runWith(parent context.Context, script, dir string, budget time.Duration) Result {
	return runSession(parent, script, dir, budget, nil)
}

// runSession is runWith, or with operands an operand run (operands.go).
func runSession(parent context.Context, script, dir string, budget time.Duration, operands *operandLog) (res Result) {
	if runtime.GOOS == "windows" {
		// The FIFO bypass in the interpreter's open is guarded by a $TMPDIR
		// under /dev/null, which is not an absolute path on Windows. Not
		// verified there, so not run there.
		return Result{Stop: "windows"}
	}
	if len(script) > MaxScriptBytes {
		return Result{Stop: "command too large"}
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	s := &session{
		cancel:     cancel,
		start:      time.Now(),
		goroutines: runtime.NumGoroutine(),
		heap:       heapBytes(),
		seen:       map[string]bool{strings.TrimSpace(script): true},
		pipeBase:   pipePrefix + randomToken() + "-",
		sideStart:  -1,
		trapStart:  -1,
		pipedStart: -1,
		operands:   operands,
	}
	defer func() {
		res = s.result(ctx)
		cancel()
	}()
	if !filepath.IsAbs(dir) {
		dir = "/"
	}
	if operands != nil {
		operands.dir = dir
	}
	// The interpreter runs on a goroutine of its own, so that a run which
	// ignores its context cannot hold the caller: a pipe read, a `wait` or
	// a pipeline's own wait does not look at the context, and the budgets
	// and the backstops act only at the next statement. None is known to
	// block (FuzzRun); if one did, the caller gets the result at the wall
	// clock backstop plus hangGrace, and the stray goroutine finds the
	// session closed.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		// A panic on this goroutine ends the run. Every handler recovers its
		// own (recovered), since the interpreter calls them on goroutines it
		// starts; a panic in the interpreter's own code there is what vet,
		// the budgets and FuzzRun are for.
		defer func() {
			if p := recover(); p != nil {
				s.halt("panic")
			}
		}()
		gctx := &guardedCtx{Context: ctx, s: s}
		s.run(gctx, script, dir, strings.NewReader(""), io.Discard, 0)
		s.sideReadings(gctx)
	}()
	select {
	case <-finished:
	case <-ctx.Done():
		// Stopped (a budget, the backstop, the caller): the goroutines
		// unwind at their next statement, which is at once.
		select {
		case <-finished:
		case <-time.After(hangGrace):
			s.halt("hang")
		}
	}
	return res
}

// hangGrace is how long a stopped run may take to unwind before the caller
// is answered without it. A backstop, like Backstop: a run unwinds in
// microseconds.
const hangGrace = 250 * time.Millisecond

// session is the state one run shares across its goroutines and its nested
// shells.
type session struct {
	cancel     context.CancelFunc
	start      time.Time
	goroutines int
	heap       uint64
	lastMem    atomic.Int64 // ns since start of the last memory read

	steps       atomic.Int64 // statements and calls started (guardedCtx.Err)
	work        atomic.Int64 // bytes materialized (account.go)
	copied      atomic.Int64 // bytes the copier materialized (files.go): not work
	launches    atomic.Int64 // pipeline stages and background jobs started
	funcCalls   atomic.Int64 // calls to the script's own functions
	interpreted atomic.Int64 // texts handed to the interpreter to parse
	patterns    atomic.Int64 // pattern bytes charged (account.go)
	pipeSeq     atomic.Int64 // numbers serialize's pipes
	// sourcePending counts `source`/`.` calls whose file is not opened
	// yet: the next read the open handler serves is that file, whatever
	// its path (account for every spelling interp resolves: ./stdin in
	// /dev, a PATH search, a pipe file).
	sourcePending atomic.Int64

	mu       sync.Mutex
	texts    []Text
	seen     map[string]bool
	calls    int
	stop     string
	closed   bool
	pipeBase string              // serialize's pipe files: pipePrefix, a random token, "-"
	pipes    map[string]*pipeBuf // serialize's pipes, by path
	funcs    map[string]bool     // the names of functions the run's texts define
	// files is what the run wrote into files, by absolute path, and side
	// the written files a shell ran, queued for a side reading once the run
	// itself has ended (files.go, #5444). sideStart is the number of texts
	// the run found before its side readings began, -1 until then. traps are
	// the trap bodies still to read, after them (#5547), and trapStart their
	// sideStart. piped are the texts cat and tee copied into a shell's stdin,
	// read last of all, among the traps' texts from pipedStart on.
	files      map[string]*writtenFile
	side       []sideReading
	sideStart  int
	traps      []sideReading
	trapStart  int
	piped      []sideReading
	pipedStart int
	// operands is set on an operand run, which alone fills it (operands.go).
	operands *operandLog
}

// defines records the functions f defines, so a call to one is counted.
func (s *session) defines(f *syntax.File) {
	syntax.Walk(f, func(n syntax.Node) bool {
		if d, ok := n.(*syntax.FuncDecl); ok && d.Name != nil {
			s.mu.Lock()
			if s.funcs == nil {
				s.funcs = map[string]bool{}
			}
			s.funcs[d.Name.Value] = true
			s.mu.Unlock()
		}
		return true
	})
}

func (s *session) result(ctx context.Context) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	stop := s.stop
	if stop == "" && ctx.Err() != nil {
		stop = "cancelled"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			stop = "time budget"
		}
	}
	s.keepUnreadTraps()
	// Pipeline stages and jobs find texts on goroutines of their own, in an
	// order the scheduler picks: sorted, the same run returns the same list.
	texts := append([]Text(nil), s.texts...)
	// The run's own texts, then its side readings' (#5444): each part
	// sorted, so a side reading never comes before a text found without it.
	split := s.sideStart
	texts, traps := texts[:s.trapStart:s.trapStart], texts[s.trapStart:]
	piped := len(traps)
	if s.pipedStart >= 0 {
		piped = s.pipedStart - s.trapStart
	}
	for _, part := range [][]Text{texts[:split], texts[split:], traps[:piped], traps[piped:]} {
		sort.SliceStable(part, func(i, j int) bool {
			if part[i].Text != part[j].Text {
				return part[i].Text < part[j].Text
			}
			if part[i].Reach != part[j].Reach {
				return part[i].Reach < part[j].Reach
			}
			return part[i].Named < part[j].Named
		})
	}
	res := Result{Texts: texts, Traps: traps, Stop: stop, Side: len(texts) - split, Steps: int(s.steps.Load()), Work: int(s.work.Load()), Patterns: int(s.patterns.Load())}
	if s.operands != nil {
		res.operands = s.operands.lines
	}
	return res
}

// halt ends the run, naming why. The first reason wins.
func (s *session) halt(why string) {
	s.mu.Lock()
	if s.stop == "" {
		s.stop = why
	}
	s.mu.Unlock()
	s.cancel()
}

func (s *session) halted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stop != "" || s.closed
}

// add records a found text. It reports false once the run should stop
// looking.
func (s *session) add(t Text) bool {
	key := strings.TrimSpace(t.Text)
	if key == "" {
		return true
	}
	s.mu.Lock()
	// A run that stopped records nothing more: what its goroutines find
	// while they unwind depends on the scheduler, not on the command.
	if s.closed || s.stop != "" || s.seen[key] {
		s.mu.Unlock()
		return true
	}
	if len(t.Text) > MaxTextBytes {
		s.mu.Unlock()
		return true // not returned: too large to judge within the budget
	}
	s.seen[key] = true
	s.texts = append(s.texts, t)
	full := len(s.texts) >= MaxTexts && s.operands == nil
	s.mu.Unlock()
	if full {
		s.halt("texts")
		return false
	}
	return true
}

// step counts one statement or call started, and applies the step budget
// and the two process-wide backstops. It runs at every statement and call
// (guardedCtx.Err).
func (s *session) step() {
	if s.steps.Add(1) > MaxSteps {
		s.halt("steps")
		return
	}
	if runtime.NumGoroutine()-s.goroutines > BackstopGoroutines {
		s.halt("goroutine backstop")
		return
	}
	now := int64(time.Since(s.start))
	if last := s.lastMem.Load(); now-last < int64(memCheckEvery) {
		return
	}
	s.lastMem.Store(now)
	if h := heapBytes(); h > s.heap && h-s.heap > heapBackstop.Load() {
		s.halt("memory backstop")
	}
}

// spend adds n bytes to the run's work, and ends the run past MaxWork.
func (s *session) spend(n int) bool {
	if s.work.Add(int64(n)) > MaxWork {
		s.halt("work")
		return false
	}
	return true
}

// recovered ends the run on a panic in a handler, which the interpreter may
// have called on a goroutine it started: there, an unrecovered panic would
// end the process (shield-server, for every caller). Deferred by every
// handler the run installs.
func (s *session) recovered(err *error) {
	if p := recover(); p != nil {
		s.halt("panic")
		if err != nil {
			*err = errHalt
		}
	}
}

// handlerHook, when set, runs at the head of the call handler with the
// command's name. A test seam: SetHandlerHookForTest.
var handlerHook atomic.Pointer[func(name string)]

// runHook runs the test hook, if one is set, with what a handler is about
// to handle: a call's name, or "open PATH", "exec NAME", "stat PATH".
func runHook(what string) {
	if h := handlerHook.Load(); h != nil && *h != nil {
		(*h)(what)
	}
}

// heapBackstop is BackstopHeap, lowered by a test (setHeapBackstopForTest)
// to show the backstop fires.
var heapBackstop = func() *atomic.Uint64 {
	var v atomic.Uint64
	v.Store(BackstopHeap)
	return &v
}()

// setHeapBackstopForTest sets the heap backstop, in a test binary only.
func setHeapBackstopForTest(n uint64) (restore func()) {
	if !testing.Testing() {
		return func() {}
	}
	old := heapBackstop.Swap(n)
	return func() { heapBackstop.Store(old) }
}

// serializeOff switches serialize off: a test seam (setSerializeForTest),
// so a test can run a pipeline stage on a goroutine interp starts and pin
// each handler's own recover.
var serializeOff atomic.Bool

// setSerializeForTest sets whether parse serializes, in a test binary only,
// and returns the restore.
func setSerializeForTest(on bool) (restore func()) {
	if !testing.Testing() {
		return func() {}
	}
	old := serializeOff.Swap(!on)
	return func() { serializeOff.Store(old) }
}

// SetHandlerHookForTest makes the handlers run f first (runHook), so a test
// can make a handler panic, or block, on a goroutine the interpreter
// started. Honoured by a test binary only: anywhere else it does nothing.
func SetHandlerHookForTest(f func(name string)) (restore func()) {
	if !testing.Testing() {
		return func() {}
	}
	old := handlerHook.Swap(&f)
	// Atomic: a goroutine a test left blocked in f may read it later.
	return func() { handlerHook.Store(old) }
}

// guardedCtx is the run's context. The interpreter asks for Err before every
// statement and call, which is where the bounds that no handler sees (an
// assignment, a loop with no command in it) are applied.
type guardedCtx struct {
	context.Context
	s *session
}

func (c *guardedCtx) Err() (err error) {
	defer c.s.recovered(nil)
	if c.Context.Err() == nil {
		c.s.step()
	}
	return c.Context.Err()
}

func heapBytes() uint64 {
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// allocBytes is the process's cumulative heap allocation, for tests.
func allocBytes() uint64 {
	sample := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// errHalt is what a handler returns once the run has stopped: the
// interpreter treats a handler's error as fatal and unwinds.
var errHalt = errors.New("dry run stopped")

// word is what the run knows of the first word of a simple command at one
// source position.
type word struct {
	dynamic bool // its value is computed at run time
	// literals are the literal words of a call that has others, unquoted;
	// nil for a call whose words are all literal (operands.go).
	literals []string
	named    string // how, for the note: "$SHELL", "a command substitution", …
	// stdin is the file its statement's last `<` redirection names, when
	// that word is a literal (#5444).
	stdin string
	// ownStdin: no later command can read the stdin this command gets, so
	// cat or tee may consume it (#5444, files.go). The statement's last
	// redirection of fd 0 is its own `<`, `<<`, `<<-` or `<<<`, or, with
	// none, the command is a pipeline stage of its own that reads the pipe
	// (not the first stage, which reads the stdin around it). False at an
	// ambiguous position (forget) and inside a function body, a group, a
	// subshell or a loop, whose stdin is shared.
	ownStdin bool
	// pipe is the pipe this command reads as a pipeline stage of its own
	// (serialize), "" when a redirection of its own replaces it.
	pipe string
}

type posKey struct{ line, col uint }

func keyOf(p syntax.Pos) posKey { return posKey{p.Line(), p.Col()} }

// positions maps the position of each simple command's first word to what
// the run knows of it. Positions are line:column within one parsed text, and
// the interpreter parses eval, source and trap text itself, from line 1. So a
// position such a text also uses is ambiguous: it is dropped (forget), and a
// call there is never taken as run-time-named. That can miss a real one, never
// invent one.
type positions struct {
	mu sync.Mutex
	m  map[posKey]word
	// depth is the level of the text these positions are of: the command
	// (0), or a shell it starts.
	depth int
}

func (p *positions) get(k posKey) (word, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w, ok := p.m[k]
	return w, ok
}

func (p *positions) forget(f *syntax.File) {
	p.mu.Lock()
	defer p.mu.Unlock()
	syntax.Walk(f, func(n syntax.Node) bool {
		if ce, ok := n.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
			delete(p.m, keyOf(ce.Args[0].Pos()))
		}
		return true
	})
}

func newPositions(f *syntax.File) *positions {
	p := &positions{m: map[posKey]word{}}
	stdin := map[posKey]string{}
	own := map[posKey]bool{}
	// The calls that are given a stdin of their own (ownStdin): the one
	// simple command of a subshell that is (serialize's `( b ) < P`, the
	// later stage of `a | b`, or the command's own `( b ) <<'EOF'`), and a
	// later stage of a pipeline left as one (serializeOff). Walk visits
	// them before the call's own statement.
	given := map[posKey]bool{}
	pipe := map[posKey]string{}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.BinaryCmd:
			// mvdan.cc/sh parses `a | b | c` as `(a | b) | c`: Y is a stage.
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				if ce, ok := n.Y.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
					given[keyOf(ce.Args[0].Pos())] = true
				}
			}
		case *syntax.Stmt:
			if sub, ok := n.Cmd.(*syntax.Subshell); ok && ownsStdin(n.Redirs, false) {
				if ce := onlyCall(sub.Stmts); ce != nil {
					k := keyOf(ce.Args[0].Pos())
					given[k] = true
					if rd := n.Redirs[len(n.Redirs)-1]; rd.Op == syntax.RdrIn {
						pipe[k] = rd.Word.Lit()
					}
				}
			}
			if ce, ok := n.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
				k := keyOf(ce.Args[0].Pos())
				own[k] = ownsStdin(n.Redirs, given[k])
				if ownsStdin(n.Redirs, false) || !ownsStdin(n.Redirs, true) {
					delete(pipe, k)
				}
				for _, rd := range n.Redirs {
					if rd.Op == syntax.RdrIn && (rd.N == nil || rd.N.Value == "0") && rd.Word != nil {
						stdin[k] = rd.Word.Lit() // "" when not a literal
					}
				}
			}
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				w := n.Args[0]
				k := keyOf(w.Pos())
				p.m[k] = word{dynamic: w.Lit() == "" && !isQuotedLiteral(w), literals: literalWords(n.Args), named: describeWord(w), stdin: stdin[k], ownStdin: own[k], pipe: pipe[k]}
			}
		}
		return true
	})
	return p
}

// ownsStdin reports whether a statement with redirs reads a stdin of its
// own, given has whether it was given one (a pipe): its last redirection
// of fd 0 decides, a `<`, `<<`, `<<-` or `<<<` yes, and `<&N`, `<>` or a
// numbered output onto fd 0 no.
func ownsStdin(redirs []*syntax.Redirect, given bool) bool {
	own := given
	for _, rd := range redirs {
		fd0 := rd.N != nil && rd.N.Value == "0"
		switch rd.Op {
		case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			if rd.N == nil || fd0 {
				own = true
			}
		case syntax.RdrInOut, syntax.DplIn:
			if rd.N == nil || fd0 {
				own = false
			}
		default:
			if fd0 {
				own = false
			}
		}
	}
	return own
}

// onlyCall is the one simple command of stmts, the run's own accounting
// calls (instrument) aside; nil when there is not exactly one.
func onlyCall(stmts []*syntax.Stmt) *syntax.CallExpr {
	var one *syntax.CallExpr
	for _, st := range stmts {
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if ok && len(ce.Args) > 0 {
			switch ce.Args[0].Lit() {
			case checkWord, launchWord, chargeWord, readWord:
				continue
			}
		}
		if !ok || len(ce.Args) == 0 || one != nil {
			return nil
		}
		one = ce
	}
	return one
}

// isQuotedLiteral reports whether w is a quoted spelling of a fixed word
// ("bash", 'bash'): its value is not computed at run time.
func isQuotedLiteral(w *syntax.Word) bool {
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
		case *syntax.SglQuoted:
			if p.Dollar {
				return false
			}
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if _, ok := q.(*syntax.Lit); !ok {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// describeWord says how a computed command word is spelled, from a fixed
// vocabulary and at most a parameter's name: "$SHELL", "${SHELL}", "$0",
// "a command substitution", "an array element", "a parameter expansion".
// "" for a word whose value is fixed.
func describeWord(w *syntax.Word) string {
	if w.Lit() != "" || isQuotedLiteral(w) {
		return ""
	}
	parts := w.Parts
	if len(parts) == 1 {
		if dq, ok := parts[0].(*syntax.DblQuoted); ok && len(dq.Parts) == 1 {
			parts = dq.Parts
		}
	}
	if len(parts) == 1 {
		switch p := parts[0].(type) {
		case *syntax.ParamExp:
			name := ""
			if p.Param != nil {
				name = p.Param.Value
			}
			plain := !p.Excl && !p.Length && !p.Width && p.Index == nil && p.Slice == nil &&
				p.Repl == nil && p.Exp == nil && p.Names == 0
			switch {
			case p.Index != nil:
				return "an array element"
			case plain && validName(name) && p.Short:
				return "$" + name
			case plain && validName(name):
				return "${" + name + "}"
			case validName(name) && p.Exp != nil:
				return "${" + name + "} with a default"
			}
			return "a parameter expansion"
		case *syntax.CmdSubst:
			return "a command substitution"
		}
	}
	return "a computed word"
}

// validName is a parameter name the note may carry: an identifier of at most
// 16 characters (a variable's name, never a token-length string), or a
// positional or special parameter.
func validName(name string) bool {
	if len(name) == 1 && strings.ContainsAny(name, "0123456789@*#?$!-") {
		return true
	}
	return len(name) <= 16 && syntax.ValidName(name)
}

// whyNesting is why a text past the nesting bound is not run (#4788). The text
// is still returned, and the caller BLOCKs it.
const whyNesting = "nesting"

// parse parses text for the interpreter, or says why it will not be run.
func (s *session) parse(text string) (*syntax.File, string) {
	if shellparse.ChainOperators(text) > maxChainOps {
		return nil, "chain operators"
	}
	var f *syntax.File
	var err error
	if e := shellparse.GuardChainBound(text, func() {
		f, err = shellparse.ParseText(text, syntax.Variant(syntax.LangBash))
	}); e != nil {
		return nil, whyNesting
	}
	if err != nil {
		return nil, "parse error"
	}
	if why := vet(f); why != "" {
		return nil, why
	}
	if s.operands != nil {
		s.mu.Lock()
		s.operands.prepare(f)
		s.mu.Unlock()
	}
	if !serializeOff.Load() {
		s.serialize(f)
	}
	instrument(f)
	if !serializeOff.Load() && startsGoroutine(f) {
		return nil, "goroutine construct"
	}
	f.Name = "bash" // $0, as the agent's shell
	return f, ""
}

// startsGoroutine reports a construct the interpreter runs on a goroutine
// it starts: a pipeline, a background, disowned or coprocess statement, a
// coproc, a process substitution. serialize and vet leave none, and a run
// must never meet one: a panic inside the interpreter's own code on such a
// goroutine cannot be recovered and ends the process, the hook or
// shield-server. parse checks what it hands the interpreter, and prepare
// checks the printed text again as the interpreter will parse it, because
// printing is not the identity (Opus pass 2, #5364: a pattern word the
// pattern charge copies into a call's arguments read back with its `;`,
// `&` and `|` as operators).
func startsGoroutine(f *syntax.File) bool {
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			if n.Background || n.Disown || n.Coprocess {
				found = true
			}
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				found = true
			}
		case *syntax.CoprocClause, *syntax.ProcSubst:
			found = true
		}
		return !found
	})
	return found
}

// serialize rewrites every pipeline and background job so the interpreter
// runs it on the goroutine that runs the script, never on one it starts.
// The interpreter starts a goroutine for a pipeline's left stage and for a
// job, and a panic inside its own code there (FuzzRun found several, in
// builtins, in the expander and in glob translation) cannot be recovered by
// anything: it would end the process, the hook or shield-server. On the
// run's goroutine, runWith recovers it and the run ends with Stop "panic".
//
// `a | b` becomes `( a ) > P; ( b ) < P`, P a pipe file of the session's,
// held in memory by the open handler: a's output, bounded by MaxWork, is
// b's input. Each stage runs in a subshell, as in bash without lastpipe: the
// interpreter alone would run the last stage in the current shell, as zsh
// does, and a value bash never has would name a command (`echo "rm -rf /" |
// mapfile -t a; ${a[0]}` runs nothing in bash). `a |& b` adds 2>&1
// to a. `x &` becomes `( x )`. What changes, all of it toward reading less,
// never more: a stage cannot stop the one before it (a writer that never
// ends runs into the step budget), a failing left stage under `set -e` ends
// the script, a job runs before what follows it, and `$!`, `wait %1` and
// `$?` after a job see no job. A launch mark heads each stage and job
// (MaxLaunches).
func (s *session) serialize(f *syntax.File) {
	syntax.Walk(f, func(n syntax.Node) bool {
		st, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		if st.Background {
			inner := *st
			inner.Background, inner.Disown, inner.Coprocess = false, false, false
			*st = syntax.Stmt{Position: st.Position, Semicolon: st.Semicolon, Cmd: subshellOf(launchedStmt(&inner))}
			return true
		}
		b, ok := st.Cmd.(*syntax.BinaryCmd)
		if !ok || (b.Op != syntax.Pipe && b.Op != syntax.PipeAll) {
			return true
		}
		pipe := s.pipeBase + strconv.FormatInt(s.pipeSeq.Add(1), 10)
		left := &syntax.Stmt{Position: b.X.Position, Cmd: subshellOf(launchedStmt(b.X)), Redirs: []*syntax.Redirect{redirect(syntax.RdrOut, "", pipe)}}
		if b.Op == syntax.PipeAll {
			left.Redirs = append(left.Redirs, redirect(syntax.DplOut, "2", "1"))
		}
		right := &syntax.Stmt{Position: b.Y.Position, Cmd: subshellOf(b.Y), Redirs: []*syntax.Redirect{redirect(syntax.RdrIn, "", pipe)}}
		st.Cmd = &syntax.Block{Lbrace: st.Position, Rbrace: st.End(), Stmts: []*syntax.Stmt{left, right}}
		return true
	})
}

// pipePrefix names the session's pipe files, under $TMPDIR (a path under
// /dev/null, so no open can reach the disk), with a prefix the interpreter's
// FIFO bypass does not use. A session's own carry a random token after it
// (session.pipeBase), so a command cannot name one: an open of any other
// path with the prefix reads empty and writes nowhere.
const pipePrefix = tmpDir + "/agentshield-pipe-"

// randomToken is 16 hex digits from crypto/rand.
func randomToken() string {
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		// No randomness: a fixed token. The parse sites are gated all the
		// same (source reads every file through vetInterpreted).
		return "0000000000000000"
	}
	return hex.EncodeToString(b[:])
}

// isPipe reports whether path is one of this session's pipe files.
func (s *session) isPipe(path string) bool { return strings.HasPrefix(path, s.pipeBase) }

func subshellOf(st *syntax.Stmt) *syntax.Subshell {
	return &syntax.Subshell{Lparen: st.Position, Rparen: st.End(), Stmts: []*syntax.Stmt{st}}
}

// launchedStmt is st headed by a launch mark, as one statement.
func launchedStmt(st *syntax.Stmt) *syntax.Stmt {
	return &syntax.Stmt{Position: st.Position, Cmd: &syntax.Block{Lbrace: st.Position, Rbrace: st.End(), Stmts: []*syntax.Stmt{callStmt(launchWord), st}}}
}

func redirect(op syntax.RedirOperator, n, word string) *syntax.Redirect {
	r := &syntax.Redirect{Op: op, Word: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: word}}}}
	if n != "" {
		r.N = &syntax.Lit{Value: n}
	}
	return r
}

// run interprets one parsed level: the command (depth 0) or the text of a
// shell it starts.
func (s *session) run(ctx context.Context, script, dir string, stdin io.Reader, stdout io.Writer, depth int) {
	f, why := s.parse(script)
	if why != "" {
		if depth == 0 {
			s.halt(why)
		}
		// A shell's text that is not interpreted is still returned: the
		// caller judges it whole. Only the search one level deeper is lost.
		return
	}
	s.defines(f)
	pos := newPositions(f)
	pos.depth = depth
	r, err := s.runner(pos, dir, stdin, stdout, depth)
	if err != nil && dir != "/" {
		// The working directory is gone: start from the root instead.
		dir = "/"
		if s.operands != nil && depth == 0 {
			s.operands.dir = dir
		}
		r, err = s.runner(pos, dir, stdin, stdout, depth)
	}
	if err != nil {
		s.halt("interpreter")
		return
	}
	_ = r.Run(ctx, f) // its exit status is the script's, not ours
}

// runner is an interpreter with every handler through which a script reaches
// the system replaced.
func (s *session) runner(pos *positions, dir string, stdin io.Reader, stdout io.Writer, depth int) (*interp.Runner, error) {
	return interp.New(
		interp.Env(s.environ()),
		interp.Dir(dir),
		interp.StdIO(stdin, stdout, io.Discard),
		interp.Params(s.params(depth)...),
		// Every handler recovers its own panic (recovered): the interpreter
		// calls them on goroutines it starts, where nothing else would.
		interp.CallHandler(func(ctx context.Context, args []string) (out []string, err error) {
			defer s.recovered(&err)
			return s.call(ctx, args, pos)
		}),
		interp.ExecHandlers(func(next interp.ExecHandlerFunc) interp.ExecHandlerFunc {
			return func(ctx context.Context, args []string) (err error) {
				defer s.recovered(&err)
				runHook("exec " + args[0])
				// next is never called: nothing executes.
				return s.exec(ctx, args, pos, dir, depth)
			}
		}),
		interp.OpenHandler(func(ctx context.Context, path string, flag int, perm os.FileMode) (f io.ReadWriteCloser, err error) {
			defer s.recovered(&err)
			runHook("open " + path)
			return s.open(ctx, path, flag, pos)
		}),
		interp.StatHandler(func(ctx context.Context, name string, follow bool) (fi fs.FileInfo, err error) {
			defer s.recovered(&err)
			runHook("stat " + name)
			return fakeDir{name}, nil
		}),
		interp.ReadDirHandler2(func(ctx context.Context, path string) (ds []fs.DirEntry, err error) {
			defer s.recovered(&err)
			return nil, nil
		}),
		interp.AccessHandler(func(ctx context.Context, path string, mode interp.AccessMode) (err error) {
			defer s.recovered(&err)
			return nil
		}),
	)
}

// call sees every simple command, builtins included, after expansion.
func (s *session) call(ctx context.Context, args []string, pos *positions) ([]string, error) {
	if len(args) == 0 {
		return args, nil
	}
	runHook(args[0])
	hc := interp.HandlerCtx(ctx)
	switch args[0] {
	case checkWord:
		return s.checkAssigned(hc, args[1:])
	case chargeWord:
		n := 0
		for _, a := range args[2:] {
			n += len(a)
		}
		if s.patterns.Add(int64(n)) > MaxPatternBytes {
			s.halt("patterns")
			return nil, errHalt
		}
		return keepStatus(args), nil
	case readWord:
		// args: readWord $? literal-bytes words...
		n := 0
		if len(args) > 2 {
			n, _ = strconv.Atoi(args[2])
			for _, a := range args[3:] {
				n += len(a) + fieldCost
			}
		}
		if !s.spend(n) {
			return nil, errHalt
		}
		return keepStatus(args), nil
	case launchWord:
		if s.launches.Add(1) > MaxLaunches {
			s.halt("launches")
			return nil, errHalt
		}
		return []string{":"}, nil
	}
	n := 0
	for _, a := range args {
		n += len(a) + fieldCost
	}
	if !s.spend(n) {
		return nil, errHalt
	}
	s.mu.Lock()
	s.calls++
	over, stopped := s.calls > MaxCalls, s.stop != "" || s.closed
	s.mu.Unlock()
	if stopped {
		return nil, errHalt
	}
	if over {
		s.halt("calls")
		return nil, errHalt
	}
	args = peelZshWords(args)
	// A call to the script's own function, by the name it runs under: the
	// peeled one (`=f` runs f; FuzzRun found the recursion it hid).
	s.mu.Lock()
	isFunc := s.funcs[args[0]]
	s.mu.Unlock()
	if isFunc && s.funcCalls.Add(1) > MaxFunctionCalls {
		s.halt("function calls")
		return nil, errHalt
	}
	name, rest := runsBuiltin(args)
	at := len(args) - len(rest) // index of rest[0] in args
	if why := crashes(name, rest); why != "" {
		s.halt(why)
		return nil, errHalt
	}
	if s.operands != nil {
		if at > 0 && !isFunc && recordsBuiltin(name) {
			s.recordOperands(args[at-1:], hc.Dir, hc.Pos, pos)
		}
		if name == "test" || name == "[" {
			args = fileTestArgs(args)
		}
	}
	switch name {
	// The parse sites (parsesites.go): eval, source, trap and alias parse
	// text at run time. Each gets the printed form of what s.parse made of
	// it (vetted, serialized, instrumented), or the run stops here.
	case "eval":
		// builtin.go "eval": strings.Join(args, " "), then parsed.
		if len(rest) > 0 {
			text := strings.Join(rest, " ")
			run, ok := s.vetInterpreted(text, pos)
			if !ok {
				return nil, errHalt
			}
			s.add(Text{Text: text, Reach: Eval})
			args = append(append([]string{}, args[:at]...), run)
		}
	case ".", "source":
		// builtin.go "source": the file is opened, then parsed. Whatever
		// path interp resolves args[0] to, the next read the open handler
		// serves is that file (openSourced).
		if len(rest) > 0 {
			s.sourcePending.Add(1)
			// A file this run wrote: read on the side (#5444). The source
			// itself reads the file as before.
			name := rest[0]
			if name == "--" && len(rest) > 1 {
				name = rest[1] // bash's source takes --; interp reads a file named --
			}
			if !s.sideFull() {
				if text, ok := s.writtenAt(hc.Dir, name); ok {
					s.queueSide(sideReading{text: text, reach: SourceFile, dir: hc.Dir, depth: pos.depth, nest: true})
				}
			}
		}
	case "trap":
		// builtin.go "trap": the callback is the first argument after its
		// flags, as interp's flag parser reads them; parsed when it fires.
		if i, ok := trapCallback(rest); ok {
			// Whatever the signal, the body is also read as a `bash -c`
			// body is, once the run has ended (files.go, #5547).
			s.queueTrap(sideReading{text: rest[i], reach: TrapBody, dir: hc.Dir, depth: pos.depth, nest: true})
			run, ok := s.vetInterpreted(rest[i], pos)
			if !ok {
				return nil, errHalt
			}
			args = append([]string{}, args...)
			args[at+i] = run
		}
	case "printf":
		size := printfSize(rest)
		if size > maxPrintfBytes {
			s.halt("printf width")
			return nil, errHalt
		}
		if !s.spend(size) {
			return nil, errHalt
		}
	case "set", "shopt":
		// Pathname expansion stays off (runner, account.go).
		for _, a := range rest {
			if a == "noglob" || len(a) > 1 && a[0] == '+' && strings.Contains(a, "f") {
				s.halt("globbing")
				return nil, errHalt
			}
		}
	case "alias":
		for _, a := range rest {
			if strings.Contains(a, "=") {
				// An alias body is re-read as words when it is used, past
				// vet: not run.
				s.halt("alias")
				return nil, errHalt
			}
		}
	case "exec":
		if len(rest) == 0 {
			// `exec` with only redirections keeps them open past the
			// statement, and a here-document's writer with them.
			s.halt("exec redirection")
			return nil, errHalt
		}
	}
	if w, ok := pos.get(keyOf(hc.Pos)); ok && w.dynamic && !dataBuiltins[args[0]] && !startsShell(args) && writable(args) {
		if !s.add(Text{Text: Reconstruct(args), Reach: RunTimeName, Named: w.named}) {
			return nil, errHalt
		}
	}
	if s.halted() {
		return nil, errHalt
	}
	return args, nil
}

// literalSubscript reports a subscript interp's unset reads without running
// anything: empty, @, *, a decimal integer or a name.
func literalSubscript(sub string) bool {
	switch sub {
	case "", "@", "*":
		return true
	}
	if syntax.ValidName(sub) {
		return true
	}
	digits := strings.TrimPrefix(sub, "-")
	if digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

// keepStatus is what a charge (word $? ...) runs as: a command that leaves
// the $? it was handed, so the statement after the charge sees its own.
func keepStatus(args []string) []string {
	if len(args) > 1 && args[1] != "0" {
		return []string{statusWord, args[1]} // exec exits with it
	}
	return []string{"true"}
}

// crashes names a builtin call that panics inside mvdan.cc/sh's interpreter
// (v3.14.1; FuzzRun found the first, a read of every panic( in interp and
// expand the rest). A panic there may be on a goroutine the interpreter
// started, which nothing can recover: it would end the process. Refused, so
// the run stops instead.
func crashes(name string, rest []string) string {
	switch name {
	case "unset":
		if slices.Contains(rest, "") {
			return "unset of an empty name"
		}
		// vars.go unsetElem parses a subscript as arithmetic at run time,
		// past s.parse (a parse site, parsesites.go): only a literal one.
		for _, a := range rest {
			if i := strings.IndexByte(a, '['); i >= 0 && !literalSubscript(strings.TrimSuffix(a[i+1:], "]")) {
				return "unset of a computed subscript"
			}
		}
	case "test", "[":
		if slices.Contains(rest, "") && (slices.Contains(rest, "-v") || slices.Contains(rest, "-R")) {
			return "test of an empty name"
		}
	case "shift":
		if len(rest) == 1 {
			if n, err := strconv.Atoi(rest[0]); err == nil && n < 0 {
				return "negative shift"
			}
		}
	}
	return ""
}

// peelZshWords drops zsh's command-word spellings, which run the rest of the
// line as the command (#4597): the precommand modifiers noglob, nocorrect and
// -, `repeat N`, and EQUALS expansion (=name). The engine reads them on every
// shell; in bash each is "command not found", so reading through them only
// adds readings.
func peelZshWords(args []string) []string {
	for len(args) > 1 {
		switch {
		case args[0] == "noglob" || args[0] == "nocorrect" || args[0] == "-":
			args = args[1:]
			continue
		case args[0] == "repeat" && len(args) > 2 && isCount(args[1]):
			args = args[2:]
			continue
		case args[0] == "repeat":
			// The count expanded to nothing (`repeat $n`): the word after
			// repeat is the command.
			args = args[1:]
			continue
		}
		break
	}
	if a := args[0]; len(a) > 1 && a[0] == '=' && !strings.ContainsAny(a[1:], "=/") {
		args = append([]string{a[1:]}, args[1:]...)
	}
	return args
}

func isCount(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// startsShell reports whether args start a shell, past exec wrappers: exec
// reads what that shell runs, which says more than its argv written back. A
// relative path (`./bash`) is a program in the working directory, not the
// shell: the engine's readers say the same.
func startsShell(args []string) bool {
	words := shellparse.StripExecWrappers(args)
	if len(words) == 0 {
		return false
	}
	if strings.Contains(words[0], "/") && !filepath.IsAbs(words[0]) {
		return false
	}
	return shellparse.IsShellInterpreter(filepath.Base(words[0]))
}

// writable reports whether a run-time-named call can be written back as a
// command line the rules read as bash would run it. Not when its name came
// from data the run cannot know (Unknown), and not when a word holds a
// space in the name or a control character anywhere: bash runs `rm<newline>`
// as a command of that name, while the rules would read the newline as a
// separator and see `rm`.
func writable(args []string) bool {
	if strings.Contains(args[0], Unknown) || strings.ContainsAny(args[0], " \t") {
		return false
	}
	for _, a := range args {
		for i := 0; i < len(a); i++ {
			if a[i] < 0x20 || a[i] == 0x7f {
				return false
			}
		}
	}
	return true
}

// vetInterpreted checks a text the interpreter is about to parse and run on
// its own (eval, trap, `source /dev/stdin`), as parse checks the command, and
// returns it instrumented and printed back, for the interpreter to run in its
// place ("" when it does not parse: the interpreter runs none of it either).
// A text it accepts makes the positions it uses ambiguous. ok is false,
// having halted the run, for a text that must not run.
func (s *session) vetInterpreted(text string, pos *positions) (run string, ok bool) {
	if len(text) > MaxTextBytes {
		s.halt("text too large")
		return "", false
	}
	if s.interpreted.Add(1) > MaxInterpreted {
		s.halt("interpreted texts")
		return "", false
	}
	out, f, why, parses := s.prepare(text)
	if !parses {
		// interp's parser is this parser (shellparse.ParseText is
		// syntax.NewParser behind the chain bound), so the interpreter would
		// fail on it too; the run stops all the same, so that what a parse
		// site parses is always a printed s.parse result.
		s.halt("parse error in an interpreted text")
		return "", false
	}
	if why == whyNesting {
		s.add(Text{Text: text, Reach: Eval}) // the caller stops the call for it
	}
	if why != "" {
		s.halt(why)
		return "", false
	}
	pos.forget(f)
	s.defines(f)
	return out, true
}

// checkAssigned is instrument's check after an assignment: the size of each
// named variable is work, and one past MaxVarBytes ends the run. It leaves
// the exit status the assignment left, as 0 or 1 (args[0] is $?).
func (s *session) checkAssigned(hc interp.HandlerContext, args []string) ([]string, error) {
	for _, name := range args[1:] {
		n := varBytes(hc.Env.Get(name))
		if n > MaxVarBytes {
			s.halt("variable size")
			return nil, errHalt
		}
		if !s.spend(n) {
			return nil, errHalt
		}
	}
	if len(args) > 0 && args[0] != "0" {
		return []string{"false"}, nil
	}
	return []string{"true"}, nil
}

// runsBuiltin returns the command a call runs and its arguments, past
// `builtin NAME` and `command [-v] [--] NAME` exactly as interp dispatches
// them (builtin.go "builtin" and "command", with its flag parser): rest is a
// suffix of args. name is "" when the call runs nothing a gate here is for:
// `builtin` of a non-builtin, `command` with a bad flag, `command -v`, or
// `command` of a program (interp then execs it, and exec starts nothing).
// A function named like a builtin is gated as the builtin: over-approximate.
func runsBuiltin(args []string) (name string, rest []string) {
	for len(args) > 0 {
		switch args[0] {
		case "builtin":
			if len(args) < 2 || !interp.IsBuiltin(args[1]) {
				return "", nil
			}
			args = args[1:]
		case "command":
			fp := mvdanFlags{remaining: args[1:]}
			for fp.more() {
				if fp.flag() != "-v" {
					return "", nil // "command: invalid option"
				}
				return "", nil // -v: prints, runs nothing
			}
			a := fp.args()
			if len(a) == 0 || !interp.IsBuiltin(a[0]) {
				return "", nil
			}
			args = a
		default:
			return args[0], args[1:]
		}
	}
	return "", nil
}

// trapCallback is the index in args (trap's arguments) of the callback
// interp's trap stores, and whether it stores one: builtin.go "trap" takes
// flags with the flag parser, fails on any but "-", and with two or more
// arguments left takes the first as the callback ("-" or "" clears it).
func trapCallback(args []string) (int, bool) {
	fp := mvdanFlags{remaining: args}
	for fp.more() {
		if fp.flag() != "-" {
			return 0, false // -l, -p: not implemented; others: invalid
		}
	}
	a := fp.args()
	if len(a) < 2 || a[0] == "-" || a[0] == "" {
		return 0, false
	}
	return len(args) - len(a), true
}

// mvdanFlags is interp's flagParser (builtin.go), line for line: which words
// a builtin takes as flags decides which word it parses as shell text.
// TestMvdanFlagsParity runs both on the same argument lists.
type mvdanFlags struct {
	current   string
	remaining []string
}

func (p *mvdanFlags) more() bool {
	if p.current != "" {
		return true
	}
	if len(p.remaining) == 0 {
		p.remaining = nil
		return false
	}
	arg := p.remaining[0]
	if arg == "--" {
		p.remaining = p.remaining[1:]
		return false
	}
	if len(arg) == 0 || (arg[0] != '-' && arg[0] != '+') {
		return false
	}
	return true
}

func (p *mvdanFlags) flag() string {
	arg := p.current
	if arg == "" {
		arg = p.remaining[0]
		p.remaining = p.remaining[1:]
	} else {
		p.current = ""
	}
	if len(arg) > 2 {
		p.current = arg[:1] + arg[2:]
		arg = arg[:2]
	}
	return arg
}

func (p *mvdanFlags) args() []string { return p.remaining }

// exec sees every program the run would start. It starts none.
func (s *session) exec(ctx context.Context, args []string, pos *positions, dir string, depth int) error {
	if s.halted() {
		return errHalt
	}
	if args[0] == statusWord && len(args) == 2 {
		// A charge's: exit with the status the statement before it left.
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 0 || n > 255 {
			n = 1
		}
		if n == 0 {
			return nil
		}
		return interp.ExitStatus(uint8(n))
	}
	hc := interp.HandlerCtx(ctx)
	if s.operands != nil {
		s.recordOperands(args, hc.Dir, hc.Pos, pos)
	}
	// A file this run wrote, run by its path (`./x.sh`, behind sudo or
	// nohup, or named like a program: `/tmp/bash`): read on the side when a
	// sh-family shell would run it (#5444). The call goes on as before.
	s.queueRunByPath(hc, args, pos, depth)
	if !startsShell(args) {
		// A program that hands an argument to a shell, as the engine's
		// carrier readers know them.
		if src := shellparse.ShellSourceArgValue(shellparse.StripExecWrappers(args)); strings.TrimSpace(src) != "" && !onlyUnknown(src) {
			named := ""
			if w, ok := pos.get(keyOf(hc.Pos)); ok {
				named = w.named
			}
			if !s.add(Text{Text: src, Reach: CarrierArg, Named: named}) {
				return errHalt
			}
			if depth+1 < MaxDepth {
				s.run(ctx, src, dir, strings.NewReader(""), hc.Stdout, depth+1)
				return nil
			}
		}
		words := shellparse.StripExecWrappers(args)
		// cat and tee copy their input into a file this run keeps (#5444),
		// reading their stdin only when no later command could.
		own := false
		if w, ok := pos.get(keyOf(hc.Pos)); ok {
			own = w.ownStdin
		}
		if s.copier(ctx, words, hc, own) {
			return nil
		}
		// A program the run does not model prints what it cannot know.
		_, _ = io.WriteString(hc.Stdout, Unknown+"\n")
		return nil
	}
	words := shellparse.StripExecWrappers(args)
	named := ""
	if w, ok := pos.get(keyOf(hc.Pos)); ok {
		named = w.named
	}
	text, reach, ok, file := shellScript(words, hc.Stdin, s)
	if ok && reach == ShellStdin {
		// A shell reading its stdin from a file this run wrote (`bash <
		// x.sh`, a literal redirection word): read on the side (#5444).
		w, _ := pos.get(keyOf(hc.Pos))
		if w.stdin != "" {
			file = w.stdin
		}
		if t, found := s.copiedInto(w.pipe); found {
			s.queuePiped(sideReading{text: t, named: named, reach: ShellStdin, dir: hc.Dir, depth: depth, nest: posixShell(filepath.Base(words[0]))})
		}
	}
	if file != "" && !s.sideFull() {
		// A script file this run wrote: read on the side (#5444). This
		// shell reads what it read before.
		if t, found := s.writtenAt(hc.Dir, file); found {
			s.queueSide(sideReading{text: t, named: named, reach: ShellFile, dir: hc.Dir, depth: depth, nest: posixShell(filepath.Base(words[0]))})
		}
	}
	if ok && !s.spend(len(text)) {
		return errHalt
	}
	if !ok || onlyUnknown(text) {
		_, _ = io.WriteString(hc.Stdout, Unknown+"\n")
		return nil
	}
	if !s.add(Text{Text: text, Reach: reach, Named: named}) {
		return errHalt
	}
	// Read a level deeper only for shells whose language is the one the
	// interpreter reads. What that shell prints is the shell's own output.
	if depth+1 < MaxDepth && posixShell(filepath.Base(words[0])) {
		s.run(ctx, text, dir, strings.NewReader(""), hc.Stdout, depth+1)
	} else {
		_, _ = io.WriteString(hc.Stdout, Unknown+"\n")
	}
	return nil
}

// posixShell reports whether name runs sh-family text (not fish or csh).
func posixShell(name string) bool {
	switch strings.TrimRight(strings.TrimLeft(name, "r"), "0123456789.-") {
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash":
		return true
	}
	return false
}

// shellScript returns the script a shell invocation would run, and how it
// gets it: its -c text, or its stdin when it names no script file (or is
// told to read stdin with -s). When it names a script file, ok is false and
// file is that operand (#5444).
func shellScript(args []string, stdin io.Reader, s *session) (text string, reach Reach, ok bool, file string) {
	cmdMode, stdinMode := false, false
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" || a == "-":
			if a == "-" {
				stdinMode = true
			}
			if i+1 < len(args) {
				if cmdMode {
					return args[i+1], ShellArg, true, ""
				}
				if !stdinMode {
					return "", 0, false, args[i+1] // a script file
				}
			}
			i = len(args)
		case a == "-o" && i+1 < len(args) && args[i+1] == "noexec":
			return "", 0, false, "" // parses, runs nothing
		case a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file":
			i++ // takes a value
		case a == "--version" || a == "--help":
			return "", 0, false, "" // prints, runs nothing
		case strings.HasPrefix(a, "--"):
			// a long option: --norc, --login, --posix, …
		case (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && len(a) > 1:
			flags := a[1:]
			if a[0] == '-' && strings.ContainsRune(flags, 'n') {
				return "", 0, false, "" // -n: reads and parses, runs nothing
			}
			if a[0] == '-' && strings.ContainsRune(flags, 'c') {
				cmdMode = true
			}
			if a[0] == '-' && strings.ContainsRune(flags, 's') {
				stdinMode = true
			}
			// `-o name` spelled in a group (`-eo pipefail`) takes the next word.
			if strings.ContainsAny(flags, "oO") {
				i++
			}
		default:
			if cmdMode {
				return a, ShellArg, true, ""
			}
			if !stdinMode {
				return "", 0, false, a // a script file: not resolvable here
			}
			i = len(args)
		}
	}
	if cmdMode {
		return "", 0, false, "" // -c with nothing after it
	}
	if stdin == nil {
		return "", 0, false, ""
	}
	text, ok = readScript(stdin, s)
	if !ok {
		return "", 0, false, ""
	}
	return text, ShellStdin, true, ""
}

// readScript reads a script from r: at most MaxStdin bytes, and only whole
// lines when there was more, or when the run stopped while the text was
// still being written. A shell runs its stdin line by line, so whole lines
// are text it would run; a cut line might be a different command.
func readScript(r io.Reader, s *session) (string, bool) {
	b, _ := io.ReadAll(io.LimitReader(r, MaxStdin+1))
	if len(b) > MaxStdin || s.halted() {
		if len(b) > MaxStdin {
			b = b[:MaxStdin]
		}
		i := strings.LastIndexByte(string(b), '\n')
		if i < 0 {
			return "", false
		}
		b = b[:i+1]
	}
	if len(b) == 0 {
		return "", false
	}
	return string(b), true
}

// isStdinPath reports whether path names the process's stdin.
func isStdinPath(path string) bool {
	switch path {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// open sees every file the run would open, through a redirection or source.
func (s *session) open(ctx context.Context, path string, flag int, pos *positions) (io.ReadWriteCloser, error) {
	write := flag&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_CREATE|os.O_TRUNC) != 0
	if !write && s.takeSource() {
		return s.openSourced(ctx, path, pos)
	}
	switch {
	case s.isPipe(path):
		// A pipeline's pipe (serialize): the left stage writes a new
		// buffer, the right stage reads what it held when it opened.
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.pipes == nil {
			s.pipes = map[string]*pipeBuf{}
		}
		if write {
			p := &pipeBuf{s: s}
			s.pipes[path] = p
			return p, nil
		}
		var b []byte
		if p := s.pipes[path]; p != nil {
			b = p.bytes()
		}
		return readOnly{bytes.NewReader(b)}, nil
	case isStdinPath(path) && !write:
		hc := interp.HandlerCtx(ctx)
		b, _ := io.ReadAll(io.LimitReader(hc.Stdin, MaxStdin))
		if !s.spend(len(b)) {
			return nil, errHalt
		}
		return readOnly{strings.NewReader(string(b))}, nil
	case strings.HasPrefix(path, "/dev/fd/"), strings.HasPrefix(path, "/proc/"):
		return nil, &os.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	case write && !strings.HasPrefix(path, "/dev/"):
		// Kept in the run's memory for a side reading (#5444); nothing
		// reaches the disk, and nothing in the run reads it back.
		s.recordWritten(interp.HandlerCtx(ctx).Dir, path)
		return s.openWrite(interp.HandlerCtx(ctx).Dir, path, flag), nil
	case write || strings.HasPrefix(path, "/dev/"):
		return nopRWC{}, nil // writes are discarded; a device reads empty
	}
	// A file's content is not known: it reads as one line that says so, so
	// a value read from it is never mistaken for an empty one.
	return readOnly{strings.NewReader(Unknown + "\n")}, nil
}

// takeSource consumes one pending source, if any.
func (s *session) takeSource() bool {
	for {
		n := s.sourcePending.Load()
		if n <= 0 {
			return false
		}
		if s.sourcePending.CompareAndSwap(n, n-1) {
			return true
		}
	}
}

// openSourced is the file a `source`/`.` call opens, whatever path interp
// resolved: what that path would read, parsed, vetted, serialized and
// instrumented by vetInterpreted and printed back; or, when any of that
// fails, no file and a stopped run. The only reader of a file's text as
// shell code is source (parsesites.go), so this is the one place a file
// becomes code.
func (s *session) openSourced(ctx context.Context, path string, pos *positions) (io.ReadWriteCloser, error) {
	hc := interp.HandlerCtx(ctx)
	text, stdin := "", false
	switch {
	case s.isPipe(path):
		s.mu.Lock()
		if p := s.pipes[path]; p != nil {
			text = string(p.bytes())
		}
		s.mu.Unlock()
	case isStdinPath(path):
		text, _ = readScript(hc.Stdin, s)
		stdin = true
	case strings.HasPrefix(path, "/dev/fd/"), strings.HasPrefix(path, "/proc/"):
		return nil, &os.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	case strings.HasPrefix(path, "/dev/"):
		// A device reads empty.
	default:
		text = Unknown + "\n"
	}
	if !s.spend(len(text)) {
		return nil, errHalt
	}
	run, ok := s.vetInterpreted(text, pos)
	if !ok {
		return nil, errHalt
	}
	if stdin && strings.TrimSpace(text) != "" {
		if !s.add(Text{Text: text, Reach: SourceStdin}) {
			return nil, errHalt
		}
	}
	return readOnly{strings.NewReader(run)}, nil
}

// printfSize is an upper bound on what printf writes for args (after any
// -v name). A width or precision costs no text, so `%999999s` is the case
// this exists for.
func printfSize(args []string) int {
	if len(args) > 1 && args[0] == "-v" {
		args = args[2:]
	}
	if len(args) == 0 {
		return 0
	}
	format, rest := args[0], args[1:]
	perUse, directives := len(format), 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		j := i + 1
		for j < len(format) && strings.IndexByte("+- #0", format[j]) >= 0 {
			j++
		}
		n := 0
		for j < len(format) && (format[j] >= '0' && format[j] <= '9' || format[j] == '.') {
			if format[j] == '.' {
				perUse += n
				n = 0
			} else if n < 1<<24 {
				n = n*10 + int(format[j]-'0')
			}
			j++
		}
		perUse += n
		if j < len(format) && format[j] != '%' {
			directives++
		}
		i = j
	}
	uses := 1
	if directives > 0 && len(rest) > directives {
		uses = (len(rest) + directives - 1) / directives
	}
	size := uses * perUse
	for _, a := range rest {
		size += len(a)
	}
	return size
}

// Reconstruct writes an argv back as a command line for the rule engine.
// A leading "~/" or "~" stays unquoted, so the rules read it as the home
// folder.
func Reconstruct(args []string) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "~" || (strings.HasPrefix(a, "~/") && !strings.ContainsAny(a, " \t\n'\"$`\\;&|<>(){}*?[]!#")) {
			parts = append(parts, a)
			continue
		}
		q, err := syntax.Quote(a, syntax.LangBash)
		if err != nil {
			q = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		parts = append(parts, q)
	}
	return strings.Join(parts, " ")
}

type nopRWC struct{}

func (nopRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopRWC) Write(p []byte) (int, error) { return len(p), nil }
func (nopRWC) Close() error                { return nil }

type readOnly struct{ io.Reader }

// pipeBuf is one pipeline's pipe, in memory. What it holds is work.
type pipeBuf struct {
	s   *session
	mu  sync.Mutex
	buf bytes.Buffer
	// copied is what cat, tee, and echo or printf run as programs, put into
	// the pipe. The run reads an Unknown line for it; the shell on the other
	// end reads it on the side (copiedInto).
	copied writtenFile
	// aside sends writes to copied (beside).
	aside bool
}

// beside runs emit with what it writes kept in copied, out of the run's sight.
func (p *pipeBuf) beside(emit func()) {
	set := func(v bool) { p.mu.Lock(); p.aside = v; p.mu.Unlock() }
	set(true)
	defer set(false)
	emit()
}

// copiedInto returns what cat and tee copied into the pipe at path.
func (s *session) copiedInto(path string) (string, bool) {
	if !s.isPipe(path) {
		return "", false
	}
	s.mu.Lock()
	p := s.pipes[path]
	s.mu.Unlock()
	if p == nil {
		return "", false
	}
	return p.copied.text()
}

func (p *pipeBuf) Write(b []byte) (int, error) {
	p.mu.Lock()
	aside := p.aside
	p.mu.Unlock()
	if aside {
		return p.copied.Write(b)
	}
	if !p.s.spend(len(b)) {
		return 0, errHalt
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.Write(b)
}

func (p *pipeBuf) Read([]byte) (int, error) { return 0, io.EOF }
func (p *pipeBuf) Close() error             { return nil }

func (p *pipeBuf) bytes() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.buf.Bytes())
}

func (readOnly) Write([]byte) (int, error) { return 0, errors.New("read-only") }
func (readOnly) Close() error              { return nil }

type fakeDir struct{ name string }

func (f fakeDir) Name() string     { return filepath.Base(f.name) }
func (fakeDir) Size() int64        { return 0 }
func (fakeDir) Mode() fs.FileMode  { return fs.ModeDir | 0o755 }
func (fakeDir) ModTime() time.Time { return time.Time{} }
func (fakeDir) IsDir() bool        { return true }
