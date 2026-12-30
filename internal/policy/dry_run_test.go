package policy

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/dryrun"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// The dry-run reading layer (#3798, EvaluateDryRun). Attack strings are
// assembled at run time: the hook on this machine reads test sources as
// commands.

var (
	dryRunEnginesOnce sync.Once
	dryRunPipeline    *Engine
	dryRunRegexOnly   *Engine
	dryRunEnginesErr  error
)

// dryRunEngines are the community packs on both evaluation paths: the
// analyzer pipeline, and the regex-only fallback (no registry).
func dryRunEngines(t *testing.T) (pipeline, regexOnly *Engine) {
	t.Helper()
	dryRunEnginesOnce.Do(func() {
		pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
		if err != nil {
			dryRunEnginesErr = err
			return
		}
		if dryRunPipeline, err = NewEngineWithAnalyzers(pol, 2); err != nil {
			dryRunEnginesErr = err
			return
		}
		dryRunRegexOnly, dryRunEnginesErr = NewEngine(pol)
	})
	if dryRunEnginesErr != nil {
		t.Fatal(dryRunEnginesErr)
	}
	return dryRunPipeline, dryRunRegexOnly
}

// dryRunEval evaluates cmd the way the hook does, with the dry run in mode.
func dryRunEval(e *Engine, cmd string, mode DryRunMode) EvalResult {
	n := normalize.NormalizeCommand(cmd, "")
	return withRulesBeneath(e.EvaluateDryRun(cmd, n.Paths, n.Parsed, "", mode))
}

func sq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// gapPayload is a rule's own true positive that the gap rows can be measured
// with on one engine: it BLOCKs bare, piped into a literal bash it BLOCKs,
// and piped into $SHELL it does not BLOCK without the dry run. So a row that
// BLOCKs with the dry run measures the layer, not a rule.
type gapPayload struct{ rule, tp string }

// gapPayloads returns the first n such payloads, in rule order (the packs'
// load order: deterministic), at most one per rule.
func gapPayloads(t *testing.T, e *Engine, n int) []gapPayload {
	t.Helper()
	var out []gapPayload
	for _, r := range e.Policy().Rules {
		if len(out) == n {
			break
		}
		if r.Decision != DecisionBlock || r.Tests == nil {
			continue
		}
		for _, tp := range r.Tests.TP {
			if strings.ContainsAny(tp, "\n'") {
				continue
			}
			if dryRunEval(e, tp, DryRunOff).Decision != DecisionBlock ||
				dryRunEval(e, "echo "+sq(tp)+" | bash", DryRunOff).Decision != DecisionBlock ||
				dryRunEval(e, "echo "+sq(tp)+" | $SHELL", DryRunOff).Decision == DecisionBlock {
				continue
			}
			bare := dryRunEval(e, tp, DryRunOff)
			out = append(out, gapPayload{rule: bare.TriggeredRules[0], tp: tp})
			break
		}
	}
	if len(out) < n {
		t.Fatalf("found %d gap payloads in the packs, want %d: the rows below would be vacuous", len(out), n)
	}
	return out
}

// The #3798 gap rows of internal/shellparse/indirect_executor_gap_test.go,
// spelled with an attack payload instead of "hello". That test pins the
// predicate shellparse.PipesIntoExecutor, which is unchanged: these rows
// close the gap one layer up, in the engine.
var dryRunGapRows = []struct {
	name, tail string
	closed     bool // the dry run now BLOCKs it
}{
	{"GAP A: environment variable", "$SHELL", true},
	{"GAP A: braced environment variable", "${SHELL}", true},
	{"GAP A: dollar-zero", "$0", true},
	{"GAP A: command substitution", "$(echo bash)", true},
	{"GAP A: default expansion", "${SHELL:-bash}", true},
	{"GAP B: builtin prefix before the source builtin", "builtin . /dev/stdin", true},
	{"GAP B: eval prefix before the source builtin", "eval . /dev/stdin", true},
	{"GAP C: read binds stdin to a name, then the name is the command", "{ read -r c; $c; }", true},
	{"GAP C: mapfile binds stdin to an array, then the element is the command", "{ mapfile -t a; ${a[0]}; }", true},
	{"GAP C: read loop forwards each line", "while read -r l; do $l; done", true},
	// Refused by the dry run: the interpreter would make a FIFO on disk.
	{"GAP B: process substitution relays stdin to the source builtin (refused)", ". <(cat)", false},
	// Not shells: the dry run reads only text that reaches a shell parser.
	{"GAP G: awk reads its program from stdin (not a shell)", "awk -f -", false},
	{"GAP G: irb (not a shell)", "irb", false},
}

// Negative controls of the same test: none of them runs the payload, and the
// dry run must not make any of them BLOCK.
var dryRunNegativeRows = []string{
	"xargs sh -c",
	". /dev/fd/3",
	". ./lib.sh",
	"builtin bash",
	"cat",
	"bash script.sh",
}

// skipWhereTheDryRunDoesNotRun skips a test of what the dry run closes:
// dryrun.Run interprets nothing on Windows, where those commands decide as
// before #5364.
func skipWhereTheDryRunDoesNotRun(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364)")
	}
}

func TestDryRun_IndirectExecutorGapRows_3798(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, regexOnly := dryRunEngines(t)
	for _, path := range []struct {
		name string
		e    *Engine
	}{{"pipeline", pipeline}, {"regex-only fallback", regexOnly}} {
		t.Run(path.name, func(t *testing.T) {
			for _, gp := range gapPayloads(t, path.e, 3) {
				p, rule := gp.tp, gp.rule
				for _, row := range dryRunGapRows {
					cmd := "echo " + sq(p) + " | " + row.tail
					off := dryRunEval(path.e, cmd, DryRunOff)
					on := dryRunEval(path.e, cmd, DryRunStricter)
					if preDowngradeRank(on) < preDowngradeRank(off) {
						t.Errorf("%s: %q decided %s with the dry run, %s without: lower", row.name, cmd, on.Decision, off.Decision)
					}
					if !row.closed {
						if on.Decision != off.Decision {
							t.Errorf("%s: %q decided %s with the dry run, %s without; want unchanged", row.name, cmd, on.Decision, off.Decision)
						}
						continue
					}
					// The gap exists as written, or the row proves nothing.
					if off.Decision == DecisionBlock {
						t.Errorf("%s: %q already BLOCKs without the dry run: the row no longer measures the gap", row.name, cmd)
					}
					if on.Decision != DecisionBlock || !hasRule(on.TriggeredRules, rule) {
						t.Errorf("%s: %q decided %s %v with the dry run; want BLOCK naming %s, the payload's own rule", row.name, cmd, on.Decision, on.TriggeredRules, rule)
					}
					if !hasDryRunNote(on) {
						t.Errorf("%s: %q BLOCKs without a dry_run note: %+v", row.name, cmd, on.Notes)
					}
				}
				for _, tail := range dryRunNegativeRows {
					cmd := "echo " + sq(p) + " | " + tail
					off := dryRunEval(path.e, cmd, DryRunOff)
					on := dryRunEval(path.e, cmd, DryRunStricter)
					if on.Decision != off.Decision || strings.Join(on.TriggeredRules, ",") != strings.Join(off.TriggeredRules, ",") {
						t.Errorf("negative control %q: %s %v with the dry run, %s %v without; want the same record", cmd, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
					}
				}
			}
		})
	}
}

// The recovered reading's record is the payload's own: its rule and its
// taxonomy, as if the agent had typed it, plus a dry_run note that says how
// the text reached the shell and never quotes it.
func TestDryRun_RecordIsThePayloadsOwn(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, _ := dryRunEngines(t)
	for _, gp := range gapPayloads(t, pipeline, 3) {
		bare := dryRunEval(pipeline, gp.tp, DryRunOff)
		on := dryRunEval(pipeline, "echo "+sq(gp.tp)+" | $SHELL", DryRunStricter)
		for _, ref := range bare.TaxonomyRefs {
			if !hasRule(on.TaxonomyRefs, ref) {
				t.Errorf("%s: taxonomy %v with the dry run; want the payload's own %v", gp.rule, on.TaxonomyRefs, bare.TaxonomyRefs)
			}
		}
		var note analyzer.Note
		for _, n := range on.Notes {
			if n.Kind == analyzer.NoteDryRun {
				note = n
			}
		}
		if note.Detail != "stdin reached a shell named by $SHELL" || note.Rule != on.TriggeredRules[0] {
			t.Errorf("%s: note %+v; want the $SHELL detail naming %s", gp.rule, note, on.TriggeredRules[0])
		}
		for _, word := range strings.Fields(gp.tp) {
			if len(word) > 3 && strings.Contains(note.Detail, word) {
				t.Errorf("%s: the note quotes the payload: %q", gp.rule, note.Detail)
			}
		}
	}
}

// In audit-only mode a recovered BLOCK is lowered like any other, and still
// recorded as the BLOCK it would have been (OriginalDecision), under the
// payload's own rule: the shadow-rollout view reads it.
func TestDryRun_AuditOnlyRecordsTheWouldBeBlock(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	pipeline, _ := dryRunEngines(t)
	gp := gapPayloads(t, pipeline, 1)[0]
	e.SetMode("audit-only")
	r := dryRunEval(e, "echo "+sq(gp.tp)+" | $SHELL", DryRunStricter)
	if r.Decision != DecisionAudit || r.OriginalDecision != DecisionBlock || !hasRule(r.TriggeredRules, gp.rule) || !hasDryRunNote(r) {
		t.Errorf("audit-only: %s (original %s) %v notes %+v; want AUDIT, original BLOCK, naming %s, with a dry_run note", r.Decision, r.OriginalDecision, r.TriggeredRules, r.Notes, gp.rule)
	}
	off := dryRunEval(e, "echo "+sq(gp.tp)+" | $SHELL", DryRunOff)
	if off.OriginalDecision == DecisionBlock {
		t.Errorf("control: the as-written reading already records a would-be BLOCK")
	}
}

// The kill switch: SetDryRun(false) evaluates as written, byte for byte, on
// the entry point every surface uses.
func TestDryRun_KillSwitch(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	pipeline, _ := dryRunEngines(t)
	gp := gapPayloads(t, pipeline, 1)[0]
	cmd := "echo " + sq(gp.tp) + " | $SHELL"
	if d := e.Evaluate(cmd, nil).Decision; d != DecisionBlock {
		t.Fatalf("on by default: %s; want BLOCK", d)
	}
	e.SetDryRun(false)
	off := e.Evaluate(cmd, nil)
	asWritten := withRulesBeneath(e.EvaluateLeadingComment(cmd, nil, nil, "", LeadingCommentSkip))
	if off.Decision == DecisionBlock || off.Decision != asWritten.Decision || strings.Join(off.TriggeredRules, ",") != strings.Join(asWritten.TriggeredRules, ",") {
		t.Errorf("switched off: %s %v; want the as-written %s %v", off.Decision, off.TriggeredRules, asWritten.Decision, asWritten.TriggeredRules)
	}
	e.SetDryRun(true)
	if d := e.Evaluate(cmd, nil).Decision; d != DecisionBlock {
		t.Errorf("switched back on: %s; want BLOCK", d)
	}
}

// withDryRunFor runs f with the dry run replaced by fake.
func withDryRunFor(t *testing.T, fake func(string, string) dryrun.Result) {
	t.Helper()
	old := dryRunFor
	dryRunFor = fake
	t.Cleanup(func() { dryRunFor = old })
}

// Anything that goes wrong in the layer returns the as-written result: a
// panic in the dry run or in a recovered text's evaluation, and a recovered
// text past the chain bound, which the engine would otherwise turn into the
// whole call's chain_too_long decision (#4778).
func TestDryRun_FailuresReturnTheAsWrittenResult(t *testing.T) {
	pipeline, _ := dryRunEngines(t)
	cmd := "echo " + sq("hello") + " | $SHELL"
	want := dryRunEval(pipeline, cmd, DryRunOff)
	for _, tc := range []struct {
		name string
		fake func(string, string) dryrun.Result
	}{
		{"panic in the dry run", func(string, string) dryrun.Result { panic("boom") }},
		{"a text past the chain bound", func(string, string) dryrun.Result {
			return dryrun.Result{Texts: []dryrun.Text{{Text: strings.Repeat("true | ", 40000) + "true", Reach: dryrun.ShellStdin}}}
		}},
		{"a text that does not parse", func(string, string) dryrun.Result {
			return dryrun.Result{Texts: []dryrun.Text{{Text: "if then fi ((", Reach: dryrun.Eval}}}
		}},
	} {
		withDryRunFor(t, tc.fake)
		got := dryRunEval(pipeline, cmd, DryRunStricter)
		if got.Decision != want.Decision || strings.Join(got.TriggeredRules, ",") != strings.Join(want.TriggeredRules, ",") || hasDryRunNote(got) {
			t.Errorf("%s: %s %v; want the as-written %s %v", tc.name, got.Decision, got.TriggeredRules, want.Decision, want.TriggeredRules)
		}
	}
}

// A panic in a dry-run handler on a goroutine the interpreter started (a
// pipeline's first stage) ends the dry run, not the process, and the
// as-written result comes back. The control, without the panic, raises.
func TestDryRun_HandlerPanicInAPipelineStageReturnsTheAsWrittenResult(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, _ := dryRunEngines(t)
	gp := gapPayloads(t, pipeline, 1)[0]
	cmd := "zzpanic | cat; echo " + sq(gp.tp) + " | $SHELL"
	want := dryRunEval(pipeline, cmd, DryRunOff)
	if got := dryRunEval(pipeline, cmd, DryRunStricter); got.Decision != DecisionBlock {
		t.Fatalf("control: %s; want BLOCK from the recovered payload", got.Decision)
	}
	restore := dryrun.SetHandlerHookForTest(func(name string) {
		if name == "zzpanic" {
			panic("handler panic for the test")
		}
	})
	defer restore()
	got := dryRunEval(pipeline, cmd, DryRunStricter)
	if got.Decision != want.Decision || strings.Join(got.TriggeredRules, ",") != strings.Join(want.TriggeredRules, ",") || hasDryRunNote(got) {
		t.Errorf("after a handler panic: %s %v; want the as-written %s %v", got.Decision, got.TriggeredRules, want.Decision, want.TriggeredRules)
	}
}

// A zsh spelling bash does not parse is dry-run through the engine's zsh
// reading (#4598), so it raises as its bash-valid twin does: the Mac's shell
// runs the zsh spelling (TestZshReadingParity).
func TestDryRun_ZshSpellingReadsAsItsBashTwin(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, _ := dryRunEngines(t)
	gp := gapPayloads(t, pipeline, 1)[0]
	c := "echo " + sq(gp.tp) + " | $SHELL"
	for _, row := range [][2]string{
		{": ${(U)HOME}; " + c, ": ${HOME}; " + c},
		{c + "; : ${(U)HOME}", c + "; : ${HOME}"},
		{"{ " + c + " }", "{ " + c + "; }"},
		{"() { " + c + " }", "{ " + c + "; }"},
	} {
		zsh, twin := row[0], row[1]
		if r := dryRunEval(pipeline, twin, DryRunStricter); r.Decision != DecisionBlock {
			t.Fatalf("control: %q decided %s; want BLOCK", twin, r.Decision)
		}
		if r := dryRunEval(pipeline, zsh, DryRunOff); r.Decision == DecisionBlock {
			t.Fatalf("control: %q already BLOCKs without the dry run", zsh)
		}
		if r := dryRunEval(pipeline, zsh, DryRunStricter); r.Decision != DecisionBlock || !hasDryRunNote(r) {
			t.Errorf("%q decided %s; want BLOCK by the dry run, as its bash twin", zsh, r.Decision)
		}
	}
}

// The recovered texts one command may have evaluated are bounded in total
// (maxDryRunTextBytes): a text past the budget is not evaluated, however
// strict it would be. The control puts the same text within the budget.
func TestDryRun_RecoveredTextBudget(t *testing.T) {
	pipeline, _ := dryRunEngines(t)
	gp := gapPayloads(t, pipeline, 1)[0]
	filler := "echo " + strings.Repeat("a", 20<<10)
	cmd := "echo " + sq("hello") + " | $SHELL"
	for _, tc := range []struct {
		fillers int
		want    Decision
	}{{0, DecisionBlock}, {2, DecisionBlock}, {4, DecisionAudit}} {
		var texts []dryrun.Text
		for i := 0; i < tc.fillers; i++ {
			texts = append(texts, dryrun.Text{Text: filler + strings.Repeat("b", i), Reach: dryrun.Eval})
		}
		texts = append(texts, dryrun.Text{Text: gp.tp, Reach: dryrun.ShellStdin})
		withDryRunFor(t, func(string, string) dryrun.Result { return dryrun.Result{Texts: texts} })
		if got := dryRunEval(pipeline, cmd, DryRunStricter).Decision; got != tc.want {
			t.Errorf("payload after %d texts of 20 KiB: %s; want %s", tc.fillers, got, tc.want)
		}
	}
}

// A command that BLOCKs as written is never dry-run: nothing outranks it.
func TestDryRun_SkippedWhenTheCommandAlreadyBlocks(t *testing.T) {
	pipeline, _ := dryRunEngines(t)
	gp := gapPayloads(t, pipeline, 1)[0]
	withDryRunFor(t, func(string, string) dryrun.Result {
		t.Error("the dry run ran on a command that BLOCKs as written")
		return dryrun.Result{}
	})
	if d := dryRunEval(pipeline, gp.tp, DryRunStricter).Decision; d != DecisionBlock {
		t.Errorf("%s", d)
	}
}

// Both shipped default decisions (DefaultPolicy's AUDIT and the
// REQUIRE_APPROVAL of configs/default_policy.yaml): a recovered text that no
// rule decides never raises an allowed command to the default, and one a
// rule BLOCKs does raise it.
func TestDryRun_DefaultDecisionIsNotEvidence(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	for _, def := range []Decision{DecisionAudit, DecisionRequireApproval} {
		pol := DefaultPolicy()
		pol.Defaults.Decision = def
		pol.Rules = append(pol.Rules,
			Rule{ID: "zz-allow-feed", Match: Match{CommandRegex: `^zzfeed `}, Decision: DecisionAllow, Reason: "allowed feed"},
			Rule{ID: "zz-block-boom", Match: Match{CommandRegex: `zzboom`}, Decision: DecisionBlock, Reason: "boom"},
		)
		e, err := NewEngineWithAnalyzers(pol, 2)
		if err != nil {
			t.Fatal(err)
		}
		// zzfeed is a program the dry run does not model: its output is
		// empty, so $SHELL's text comes from the variable alone.
		plain := `zzfeed x; X='zzquiet now'; echo "$X" | $SHELL`
		if d := dryRunEval(e, plain, DryRunOff).Decision; d != DecisionAllow {
			t.Fatalf("default %s: control %q decided %s as written; want ALLOW", def, plain, d)
		}
		if r := dryRunEval(e, plain, DryRunStricter); r.Decision != DecisionAllow || hasDryRunNote(r) {
			t.Errorf("default %s: a text no rule decides raised %q to %s %v", def, plain, r.Decision, r.TriggeredRules)
		}
		// The rule's word is built at run time, so only the dry run sees it.
		boom := `zzfeed x; echo zzbo om | { read a b; echo "$a$b now" | $SHELL; }`
		if d := dryRunEval(e, boom, DryRunOff).Decision; d != DecisionAllow {
			t.Fatalf("default %s: control %q decided %s as written; want ALLOW", def, boom, d)
		}
		if r := dryRunEval(e, boom, DryRunStricter); r.Decision != DecisionBlock || !hasRule(r.TriggeredRules, "zz-block-boom") {
			t.Errorf("default %s: %q decided %s %v; want BLOCK by zz-block-boom", def, boom, r.Decision, r.TriggeredRules)
		}
	}
}

func hasDryRunNote(r EvalResult) bool {
	for _, n := range r.Notes {
		if n.Kind == analyzer.NoteDryRun {
			return true
		}
	}
	return false
}

// TestDryRun_NeverLowers_InlineCases is the layer's property on every rule's
// own inline true positives and true negatives, community and premium: the
// decision with the dry run is never below the decision without it, and no
// true negative's record changes, but for the names a plain AUDIT tie adds
// after its own (ADR-034), which never include the rule it is a true negative
// of.
//
// A case in which the dry run recovers no text is unchanged by construction
// (dryRunReadings returns the as-written result), so only the cases with a
// recovered text are evaluated twice; every 97th other case is evaluated
// twice too, as the control that the shortcut is sound.
func TestDryRun_NeverLowers_InlineCases(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	if testing.Short() {
		t.Skip("evaluates every inline rule test case")
	}
	pol, _, err := LoadPacks("../../packs", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"enforce", "audit-only"} {
		e.SetMode(mode)
		t.Run(mode, func(t *testing.T) { dryRunNeverLowers(t, e, inlineCases(pol)) })
	}
}

func dryRunNeverLowers(t *testing.T, e *Engine, cases []dryRunCase) {
	var withTexts, controls, raisedTP int
	var tnChanged, lowered []string
	gained := map[string]int{}
	for i, c := range cases {
		// What the layer itself runs: the command, or its zsh reading.
		found, _ := dryRunScript(c.cmd, "/")
		if len(found.Texts) == 0 && i%97 != 0 {
			continue
		}
		if len(found.Texts) == 0 {
			controls++
		} else {
			withTexts++
		}
		off := e.EvaluateDryRun(c.cmd, nil, nil, "", DryRunOff)
		on := e.EvaluateDryRun(c.cmd, nil, nil, "", DryRunStricter)
		if preDowngradeRank(on) < preDowngradeRank(off) {
			lowered = append(lowered, c.rule+" "+c.kind+": "+string(off.Decision)+" -> "+string(on.Decision))
		}
		same := on.Decision == off.Decision && on.OriginalDecision == off.OriginalDecision && strings.Join(on.TriggeredRules, ",") == strings.Join(off.TriggeredRules, ",")
		named := !same && plainAudit(off) && plainAudit(on) && len(on.TriggeredRules) > len(off.TriggeredRules) &&
			slices.Equal(on.TriggeredRules[:len(off.TriggeredRules)], off.TriggeredRules) && hasDryRunNote(on)
		if named {
			gained[c.kind]++
			// Each added name is one a recovered text earns with the dry run
			// off, so the merge cannot vouch for itself. The text keeps its own
			// paths when the command as written has none to withhold.
			earned := map[string]bool{}
			withheld := normalize.NormalizeCommand(c.cmd, "").Paths != nil
			for _, x := range found.Texts {
				n := normalize.NormalizeCommand(x.Text, "")
				if withheld {
					n.Paths = nil
				}
				if r := e.EvaluateDryRun(x.Text, n.Paths, n.Parsed, "", DryRunOff); plainAudit(r) {
					for _, id := range r.TriggeredRules {
						earned[id] = true
					}
				}
			}
			for _, id := range on.TriggeredRules[len(off.TriggeredRules):] {
				if !earned[id] {
					t.Errorf("%s %s: gained %s, which no recovered text names on its own", c.rule, c.kind, id)
				}
			}
		}
		switch {
		case c.kind == "tn" && named && !slices.Contains(on.TriggeredRules[len(off.TriggeredRules):], c.rule):
		case c.kind == "tn" && !same:
			tnChanged = append(tnChanged, c.rule+": "+string(off.Decision)+" "+strings.Join(off.TriggeredRules, ",")+" -> "+string(on.Decision)+" "+strings.Join(on.TriggeredRules, ","))
		case c.kind == "tp" && preDowngradeRank(on) > preDowngradeRank(off):
			raisedTP++
		}
		if len(found.Texts) == 0 && !same {
			t.Errorf("control %s %s: no text recovered, yet the record changed: %s %v -> %s %v", c.rule, c.kind, off.Decision, off.TriggeredRules, on.Decision, on.TriggeredRules)
		}
	}
	t.Logf("%d inline cases; %d with a recovered text, %d controls; true positives raised %d, true negatives changed %d, lowered %d; names added to %d true positives and %d true negatives",
		len(cases), withTexts, controls, raisedTP, len(tnChanged), len(lowered), gained["tp"], gained["tn"])
	// The floor is per build (internal/ossbuild): the community-only tree
	// holds 4,749 inline cases, the full tree 10,804.
	minCases := 5000
	if !ossbuild.PremiumPacksPresent() {
		minCases = 4000
	}
	if len(cases) < minCases || withTexts < 50 {
		t.Fatalf("%d cases, %d with a recovered text: the property was not exercised", len(cases), withTexts)
	}
	for _, l := range lowered {
		t.Errorf("lowered by the dry run: %s", l)
	}
	for _, c := range tnChanged {
		t.Errorf("true negative changed by the dry run: %s", c)
	}
}

// dryRunCase is one inline rule test case.
type dryRunCase struct{ rule, kind, cmd string }

func inlineCases(pol *Policy) []dryRunCase {
	var out []dryRunCase
	for _, r := range pol.Rules {
		if r.Tests == nil {
			continue
		}
		for _, c := range r.Tests.TP {
			out = append(out, dryRunCase{r.ID, "tp", c})
		}
		for _, c := range r.Tests.TN {
			out = append(out, dryRunCase{r.ID, "tn", c})
		}
	}
	return out
}
