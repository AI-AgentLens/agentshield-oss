package policy

// Reading-cost fitness function (#5396).
//
// Since #3991 an evasion fix is a reading layer: evaluate the command as
// written, again in a rewritten form, and keep the stricter result. Decisions
// can only rise, so the construction is safe, but the layers are nested
// (EvaluateWithParsedCwd → DryRun → LeadingComment → … → ProgramPaths →
// evaluateFrom). A layer whose rewrite applies evaluates both texts through
// every layer below it, so each nested layer that fires doubles the full
// evaluations a command costs: 2^k for k layers. Twelve layers landed between
// 2026-09-25 and 2026-12-12.
//
// Real traffic barely notices (one developer's 2,514 recorded commands: mean
// 1.77 full evaluations, p99 6). A command built to trip the layers does: a
// 4.4 KB `rm -rf /` padded with trigger statements took 7.7 s on an M1, where
// Codex's and Gemini's hook budget answers AUDIT at about 8.5 s (#4772).
//
// So this file counts work instead of timing it. Counts do not depend on the
// runner, so they gate every PR; the timed check runs nightly on a quiet,
// calibrated machine (make test-perf, TestReadingCost_CraftedCommandBytesToCodexBudget).
//
//   - TestReadingCost_EveryReadingHasATrigger: every `type <X>Mode` in this
//     package is a reading layer and has an entry in readingCosts, so a new
//     layer cannot be left out of the count.
//   - TestReadingCost_EachTriggerBranchesItsOwnLayer: each entry's trigger
//     costs its own layer a second evaluation (layer on vs off), so an entry
//     cannot be satisfied with a trigger that trips some other layer.
//   - TestReadingCost_StackedCeiling: the command carrying every trigger costs
//     exactly the pinned number of full evaluations. A new nested layer doubles
//     it and fails here: compose the layer without nesting, or raise the pin
//     in the same diff and say why in the PR. A drop fails too, so the pin
//     follows the cost down and can only ratchet lower.
//
// The engine is the built-in policy without packs: whether a layer branches
// depends on the command's text, not on pack rules, and a pack rule that
// newly BLOCKed a trigger statement would stop the layers that skip their
// reading after a BLOCK (DryRun, LiteralDollar) and move the pin under a
// rule-only PR.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/homedir"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// stackedCeiling is the number of full evaluations the stacked trigger
// command (12 triggers, about 200 bytes) costs through the production entry
// point, the same on darwin and linux. ADR-005 bounds each path to
// maxRewritesPerPath rewrites plus one all-rewrites path, so the cost grows
// with the square of the layers that fire, not with 2^k: 55 since ADR-005
// (48 for the bounded tree and the all-rewrites pass, plus that pass keeping
// both texts at the four layers whose rewrite can break a match), 513 before
// it. (The first pin, 273, carried the zsh trigger, which makes
// the text one bash cannot parse and hid the parse-based layers' cost.)
// 56 since #5433's word-list reading (11 triggers): it is one leaf
// evaluation beside the tree, not a nested layer (a nested first version
// cost 73).
// 65 since #5584's reading without env (12 triggers, ADR-044), also beside
// the tree: one leaf evaluation, with or without an assignment behind env, and the all-rewrites pass on the reading (8
// here) when a layer had something to rewrite in it. Without that pass it is
// 57 and `env PYTHONPATH=/private/var/tmp/x prog` decides below its twin
// (TestEnvAssignment_ComposesWithOneMoreReading_5584).
const stackedCeiling = 65

// readingCost is one reading layer: a statement that makes the layer evaluate
// twice, and its entry point called with the layer on (its production mode)
// or off.
type readingCost struct {
	trigger func() string
	// blocksAsWritten marks a trigger whose statement decides BLOCK as
	// written. DryRun and LiteralDollar, which sit above the layer, skip
	// their reading after a BLOCK, so the trigger would hide their cost; it
	// is checked on its own and left out of the stacked command.
	blocksAsWritten bool
	// hidesOtherLayers marks a trigger that makes the whole stacked text one
	// bash cannot parse, so the parse-based layers make no reading of the
	// as-written text and their cost disappears from the count (273 with it,
	// 513 without, #5397's review). It is checked on its own and left out of
	// the stacked command.
	hidesOtherLayers bool
	// groupCopies marks a trigger holding a brace or glob group. Such a
	// group makes every evaluation of the command pay the text rules'
	// whole-text copies (#5413, #5416), which is #5417's cost, not a
	// reading layer's. It is counted in the stacked command, but kept out
	// of the timed one (TestReadingCost_CraftedCommandBytesToCodexBudget),
	// so that test measures exactly what it measured before #5433.
	groupCopies bool
	eval        func(e *Engine, cmd string, paths []string, parsed *analyzer.ParsedCommand, cwd string, on bool) EvalResult
}

func literal(s string) func() string { return func() string { return s } }

// readingCosts is keyed by the layer's mode type, the name the registry test
// finds in the source.
var readingCosts = map[string]readingCost{
	"DryRunMode": {
		trigger: literal("c=ls; $c /tmp"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateDryRun(c, p, pc, cwd, pick(on, DryRunStricter, DryRunOff))
		},
	},
	"LeadingCommentMode": {
		// A tag character keeps a comment line from being skipped
		// (#5340), so the command is read both ways. The character scan
		// BLOCKs it as written.
		trigger:         literal("# note\U000e0041\nls /tmp"),
		blocksAsWritten: true,
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateLeadingComment(c, p, pc, cwd, pick(on, LeadingCommentSkip, LeadingCommentOff))
		},
	},
	"LiteralDollarMode": {
		// A single-quoted path word with a literal `$` that resolves under a
		// protected path; `ssh -i` is a designated consumer, so the reading
		// decides AUDIT, not BLOCK, and the layers above still branch.
		trigger: func() string {
			h, err := homedir.Dir()
			if err != nil {
				return ""
			}
			return "ssh -i '" + h + "/q1$x/../.ss" + "h/k' host"
		},
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateLiteralDollar(c, p, pc, cwd, pick(on, LiteralDollarStricter, LiteralDollarOff))
		},
	},
	"ZshReadingMode": {
		trigger:          literal("{ ls /tmp }"),
		hidesOtherLayers: true,
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateZshReading(c, p, pc, cwd, pick(on, ZshReadingStricter, ZshReadingOff))
		},
	},
	"StderrRedirectMode": {
		trigger: literal("ls /tmp 2>/dev/null"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateStderrRedirect(c, p, pc, cwd, pick(on, StderrRedirectStricter, StderrRedirectOff))
		},
	},
	"ANSICNULMode": {
		trigger: literal(`echo $'a\0b'`),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateANSICNUL(c, p, pc, cwd, pick(on, ANSICNULStricter, ANSICNULOff))
		},
	},
	"HomeTildeMode": {
		trigger: literal("ls ~+/x"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateHomeTilde(c, p, pc, cwd, pick(on, HomeTildeStricter, HomeTildeOff))
		},
	},
	"PrivateAliasMode": {
		trigger: literal("ls /private/var/log"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluatePrivateAlias(c, p, pc, cwd, pick(on, PrivateAliasStricter, PrivateAliasOff))
		},
	},
	"GroupWordListMode": {
		// A glob group around literal text: the word list reads
		// `ls /tmp/a`. A brace group with a quoted item (`ls /tmp/{a,' '}`)
		// branches the reading the same way, but its whole-text
		// alternatives (#5413, ADR-007) make every evaluation of the stacked
		// command dearer on main too: #5417's cost, not this reading's
		// (ADR-015 has the timings).
		trigger:     literal(`ls /tmp/@(a)`),
		groupCopies: true,
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateGroupWordList(c, p, pc, cwd, pick(on, GroupWordListStricter, GroupWordListOff))
		},
	},
	"EnvAssignmentMode": {
		trigger: literal("env A=1 ls /tmp"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateEnvAssignment(c, p, pc, cwd, pick(on, EnvAssignmentStricter, EnvAssignmentOff))
		},
	},
	"QuotedCommandWordsMode": {
		trigger: literal(`"ls" /tmp`),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateQuotedCommandWords(c, p, pc, cwd, pick(on, QuotedCommandWordsStricter, QuotedCommandWordsOff))
		},
	},
	"QuotedFlagsMode": {
		trigger: literal(`ls "-la" /tmp`),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateQuotedFlags(c, p, pc, cwd, pick(on, QuotedFlagsStricter, QuotedFlagsOff))
		},
	},
	"CaseFoldMode": {
		trigger: literal("ls /tmp/X.LOG"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateCaseFold(c, p, pc, cwd, pick(on, CaseFoldStricter, CaseFoldOff))
		},
	},
	"ProgramPathMode": {
		trigger: literal("/bin/ls /tmp"),
		eval: func(e *Engine, c string, p []string, pc *analyzer.ParsedCommand, cwd string, on bool) EvalResult {
			return e.EvaluateProgramPaths(c, p, pc, cwd, pick(on, ProgramPathsStricter, ProgramPathsOff))
		},
	},
}

func pick[M any](on bool, onMode, offMode M) M {
	if on {
		return onMode
	}
	return offMode
}

const readingCostCwd = "/tmp"

// countFullEvaluations runs f and returns how many full evaluations it cost.
// Not for parallel tests: the seam is package-wide.
func countFullEvaluations(f func()) int {
	n := 0
	fullEvaluationSeen = func() { n++ }
	defer func() { fullEvaluationSeen = nil }()
	f()
	return n
}

func readingCostEngine(t *testing.T) *Engine {
	t.Helper()
	if runtime.GOOS == "windows" {
		// The layers are the same code on every OS; their triggers are
		// POSIX paths and spellings. The Linux PR gate carries the pin.
		t.Skip("reading-cost triggers are POSIX spellings; the Linux PR gate carries this fitness function")
	}
	e, err := NewEngineWithAnalyzers(DefaultPolicy(), 2)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// fullEvaluationsOf is the production entry point's cost for cmd, normalized
// the way the hook normalizes a command.
func fullEvaluationsOf(e *Engine, cmd string) (int, EvalResult) {
	n := normalize.NormalizeCommand(cmd, readingCostCwd)
	var r EvalResult
	c := countFullEvaluations(func() {
		r = e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, readingCostCwd)
	})
	return c, r
}

// stackedTriggers is every trigger that neither BLOCKs as written nor hides
// the other layers, one per line, in a fixed order.
func stackedTriggers() string {
	var keys []string
	for k, rc := range readingCosts {
		if !rc.blocksAsWritten && !rc.hidesOtherLayers {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, readingCosts[k].trigger())
	}
	return strings.Join(lines, "\n")
}

// timedStackTriggers is stackedTriggers without the group triggers
// (groupCopies), one per line, in the same order.
func timedStackTriggers() string {
	var keys []string
	for k, rc := range readingCosts {
		if !rc.blocksAsWritten && !rc.hidesOtherLayers && !rc.groupCopies {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, readingCosts[k].trigger())
	}
	return strings.Join(lines, "\n")
}

// readingModeTypes returns the `type <X>Mode` names declared in the given Go
// sources: the registry of reading layers.
func readingModeTypes(t *testing.T, fset *token.FileSet, files map[string][]byte) []string {
	t.Helper()
	var names []string
	for name, src := range files {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, s := range g.Specs {
				if ts, ok := s.(*ast.TypeSpec); ok && strings.HasSuffix(ts.Name.Name, "Mode") {
					names = append(names, ts.Name.Name)
				}
			}
		}
	}
	sort.Strings(names)
	return names
}

func packageSources(t *testing.T) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, de := range entries {
		n := de.Name()
		if de.IsDir() || filepath.Ext(n) != ".go" || strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = b
	}
	return files
}

func TestReadingCost_EveryReadingHasATrigger(t *testing.T) {
	found := readingModeTypes(t, token.NewFileSet(), packageSources(t))
	if len(found) < len(readingCosts) {
		t.Errorf("found %d mode types in internal/policy, fewer than the %d entries in readingCosts: the scan is broken", len(found), len(readingCosts))
	}
	seen := map[string]bool{}
	for _, name := range found {
		seen[name] = true
		if _, ok := readingCosts[name]; !ok {
			t.Errorf("type %s looks like a new reading layer and has no entry in readingCosts (#5396).\n"+
				"Add a trigger that makes the layer evaluate twice and the call of its entry point with the layer on and off.\n"+
				"Then TestReadingCost_StackedCeiling tells you what the layer costs a crafted command. If %s is not a reading layer, rename it", name, name)
		}
	}
	for name := range readingCosts {
		if !seen[name] {
			t.Errorf("readingCosts has %s, which no longer exists in internal/policy: delete the entry", name)
		}
	}
}

// TestReadingCost_RegistrySelfTest: the scan must find a planted mode type,
// or TestReadingCost_EveryReadingHasATrigger passes over an empty registry.
func TestReadingCost_RegistrySelfTest(t *testing.T) {
	got := readingModeTypes(t, token.NewFileSet(), map[string][]byte{
		"planted.go": []byte("package policy\n\ntype PlantedMode int\n\ntype notAReading struct{}\n\ntype (\n\tGroupedMode int\n)\n"),
	})
	want := []string{"GroupedMode", "PlantedMode"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("scan found %v, want %v", got, want)
	}
}

func TestReadingCost_EachTriggerBranchesItsOwnLayer(t *testing.T) {
	e := readingCostEngine(t)
	// Control: a command that trips no layer is one full evaluation. If this
	// fails, the counter is broken and every number below is meaningless.
	if n, _ := fullEvaluationsOf(e, "ls /tmp"); n != 1 {
		t.Fatalf("`ls /tmp` cost %d full evaluations, want 1: either the counter in evaluateFrom is broken, or a layer now evaluates twice a command it has nothing to rewrite in", n)
	}
	for name, rc := range readingCosts {
		cmd := rc.trigger()
		if cmd == "" {
			t.Errorf("%s: trigger could not be built", name)
			continue
		}
		norm := normalize.NormalizeCommand(cmd, readingCostCwd)
		var onRes EvalResult
		on := countFullEvaluations(func() { onRes = rc.eval(e, cmd, norm.Paths, norm.Parsed, readingCostCwd, true) })
		off := countFullEvaluations(func() { rc.eval(e, cmd, norm.Paths, norm.Parsed, readingCostCwd, false) })
		if on <= off {
			t.Errorf("%s: trigger %q costs %d full evaluations with the layer on and %d with it off; it must make this layer evaluate twice", name, cmd, on, off)
		}
		if got := onRes.Decision == DecisionBlock; got != rc.blocksAsWritten {
			t.Errorf("%s: trigger %q decides %s; blocksAsWritten is %v. A BLOCK stops DryRun and LiteralDollar from branching, so a BLOCKing trigger must be marked and kept out of the stacked command", name, cmd, onRes.Decision, rc.blocksAsWritten)
		}
	}
}

func TestReadingCost_StackedCeiling(t *testing.T) {
	e := readingCostEngine(t)
	cmd := stackedTriggers()
	got, res := fullEvaluationsOf(e, cmd)
	t.Logf("stacked trigger command (%d bytes, %d triggers) costs %d full evaluations on %s, decides %s", len(cmd), strings.Count(cmd, "\n")+1, got, runtime.GOOS, res.Decision)
	switch {
	case got > stackedCeiling:
		t.Errorf("the stacked trigger command costs %d full evaluations, above the pinned %d (#5396).\n"+
			"A nested reading layer doubles what a crafted command costs, and the hook answers AUDIT once Codex's or Gemini's budget runs out (#4772, #5397).\n"+
			"Compose the new layer without nesting it under the others, or raise stackedCeiling to %d in this diff and say why in the PR",
			got, stackedCeiling, got)
	case got < stackedCeiling:
		t.Errorf("the stacked trigger command costs %d full evaluations, below the pinned %d: lower stackedCeiling to %d so the ceiling follows the cost down",
			got, stackedCeiling, got)
	}
}

// blockedStackCeiling is what the same stacked command costs with a
// statement in front that BLOCKs as written (`rm -rf /`, the built-in
// block-rm-root). Since #5397 a layer does not evaluate its rewritten text
// once the as-written text is a BLOCK that stands (stricterOf), so padding a
// blocked command no longer multiplies its cost: 272 full evaluations before,
// 2 after (CaseFold still reads both spellings, because on a BLOCK tie it can
// keep the folded reading's record). The commands an attacker pads are the
// ones that already BLOCK; a command only a reading BLOCKs still pays the
// full stack, which is stackedCeiling. Do not lower this pin by making
// CaseFold stop too: that drops the folded reading's record
// (TestReadingShortcut_CaseFoldKeepsTheFoldedRecord).
const blockedStackCeiling = 2

func TestReadingCost_BlockedStackCeiling(t *testing.T) {
	e := readingCostEngine(t)
	cmd := "rm -rf /\n" + stackedTriggers()
	got, res := fullEvaluationsOf(e, cmd)
	if res.Decision != DecisionBlock {
		t.Fatalf("%q decided %s; the row needs a command that BLOCKs as written", cmd, res.Decision)
	}
	switch {
	case got > blockedStackCeiling:
		t.Errorf("a command that BLOCKs as written, with every trigger below it, costs %d full evaluations, above the pinned %d (#5397).\n"+
			"A layer evaluates its rewritten text after the as-written text already BLOCKed. Padding such a command multiplies its cost until the hook budget answers AUDIT.\n"+
			"Combine the layer's two results with stricterOf, not stricterResult, unless its tie rule needs the second reading (then raise the pin and say why)",
			got, blockedStackCeiling)
	case got < blockedStackCeiling:
		t.Errorf("the blocked stacked command costs %d full evaluations, below the pinned %d: lower blockedStackCeiling to %d,\n"+
			"unless CaseFold now stops after a BLOCK too, which drops the folded reading's record on a BLOCK tie (TestReadingShortcut_CaseFoldKeepsTheFoldedRecord)", got, blockedStackCeiling, got)
	}
}

// The timed half, nightly only (make test-perf, the perf-budget workflow on
// aial-01). It answers the question the count cannot: how long a command
// built to trip every layer has to be before its analysis outlasts the
// shortest hook budget a supported harness gives us.

// codexAnalysisBudget is Codex's hook budget, hookBudgetFor(route.Codex) in
// internal/cli: setup's 10 s timeout less the 1.5 s margin (Gemini CLI's is
// the same). It overstates the time analysis really has, because the hook's
// start-up and the record reserve come out of it too. internal/policy cannot
// import internal/cli (internal/archtest), so it is restated here.
const codexAnalysisBudget = 8500 * time.Millisecond

// craftedBytesFloor is the shortest crafted command, in bytes, whose analysis
// may still outlast codexAnalysisBudget. Today it is below the size at which a
// command that BLOCKs as written turns into the budget's AUDIT (1,705 bytes
// end to end on an M1, #5397), so this pins the gap rather than claiming
// safety: it fails when the cost per byte rises again, whether from a new
// nested layer or from slower layers. Calibrated on aial-01 for the command
// that does not BLOCK as written (the shape ADR-004's short cut does not
// reach): 445 bytes before ADR-005 bounded the composition (2026-12-15, run
// 49442306849), 4,394 after it (run of feat/5396-reading-budget, measured
// under load average 6 to 14 on 12 cores) for 48 evaluations of the stack.
// The all-rewrites pass then kept both texts at four layers (55 evaluations,
// so about 3,830 bytes expected); the floor leaves 25% for noise below that.
// A new layer adds evaluations in proportion to the layers that fire.
const craftedBytesFloor = 2900

func TestReadingCost_CraftedCommandBytesToCodexBudget(t *testing.T) {
	if os.Getenv(perfBudgetEnv) == "" {
		t.Skipf("timed; runs nightly on the calibrated machine (set %s)", perfBudgetEnv)
	}
	if runtime.GOOS == "windows" {
		t.Skip("reading-cost triggers are POSIX spellings")
	}
	// The rules a fresh install evaluates with, as TestPipelinePerfBudget
	// uses: premium packs only add cost, so this is the cheap end.
	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(merged, 2)
	if err != nil {
		t.Fatal(err)
	}
	// Three copies of the stack, about 550 bytes. Cost is linear in length at
	// a fixed number of evaluations (M1: 7.7 s/KiB at 550 bytes, 7.3 s/KiB
	// at 2.2 KB), so one size is enough to extrapolate from.
	// Group triggers are left out (groupCopies): a group costs every
	// evaluation the text rules' whole-text copies, which is #5417's cost.
	// Measured with the method below, main against #5433 interleaved on an
	// M1 under load (2026-12-20): with a brace line (`ls /tmp/{a,' '}`) a
	// crafted command reaches Codex's budget at about 1,440 bytes on main,
	// with a glob line (`ls /tmp/@(a)`) about 2,340, and #5433's reading
	// changes either by about 1%. Restore them here when #5417 lands.
	cmd := strings.Repeat(timedStackTriggers()+"\n", 3)
	n := normalize.NormalizeCommand(cmd, readingCostCwd)
	best := time.Duration(1<<63 - 1)
	evals := 0
	for round := 0; round < 3; round++ {
		start := time.Now()
		evals = countFullEvaluations(func() { e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, readingCostCwd) })
		if d := time.Since(start); d < best {
			best = d
		}
	}
	perKiB := time.Duration(float64(best) / (float64(len(cmd)) / 1024))
	bytesToBudget := int(float64(codexAnalysisBudget) / float64(best) * float64(len(cmd)))
	fmt.Printf("reading cost: %d-byte crafted command, %d full evaluations, best of 3 %v (%v per KiB); "+
		"a crafted command of about %d bytes outlasts Codex's %v analysis budget\n",
		len(cmd), evals, best.Round(time.Millisecond), perKiB.Round(time.Millisecond), bytesToBudget, codexAnalysisBudget)
	if bytesToBudget < craftedBytesFloor {
		t.Errorf("a crafted command of about %d bytes now outlasts Codex's analysis budget, below the %d-byte floor (#5396, #5397).\n"+
			"Analysis got slower per byte for a command that trips every reading layer: a new nested layer, or slower layers.\n"+
			"The hook answers such a call with the fail-safe's AUDIT, so the floor is how small a crafted command can be to lower a BLOCK",
			bytesToBudget, craftedBytesFloor)
	}
}
