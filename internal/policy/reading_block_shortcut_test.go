package policy

// #5397: a reading layer no longer evaluates its rewritten text once the
// as-written text is a BLOCK that stands (stricterOf). The claim is that this
// changes nothing but cost: every decision and every record, the unexported
// keep, decider and rules-beneath fields included, is what the full
// evaluation returns. This file checks that claim against the full evaluation
// (eagerReadings) in each mode that ranks results differently: enforce,
// audit-only with a self-protection keep, audit-only with enforce_rules, and
// the #4748 tie where only the rewritten reading's keep raises a lowered
// BLOCK.

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// shortcutConfig is one engine set-up the comparison runs in.
type shortcutConfig struct {
	name   string
	engine *Engine
	cmds   []string
}

// evalBothWays returns the production (short-cut) result, the full
// evaluation's result, and the full evaluations each cost.
func evalBothWays(e *Engine, cmd string) (lazy, eager EvalResult, nLazy, nEager int) {
	n := normalize.NormalizeCommand(cmd, readingCostCwd)
	nLazy = countFullEvaluations(func() { lazy = e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, readingCostCwd) })
	eagerReadings = true
	defer func() { eagerReadings = false }()
	nEager = countFullEvaluations(func() { eager = e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, readingCostCwd) })
	return
}

// shortcutCorpus is every BLOCK rule's inline true positives (every stride-th
// one unless full), each alone and with each reading trigger after it and
// before it, plus a sample of the true negatives, which take the same path
// with nothing to cut.
func shortcutCorpus(pol *Policy, full bool) []string {
	stride := 40
	if full {
		stride = 1
	}
	var tps, tns []string
	for _, r := range pol.Rules {
		if r.Tests == nil {
			continue
		}
		if r.Decision == DecisionBlock {
			tps = append(tps, r.Tests.TP...)
		}
		tns = append(tns, r.Tests.TN...)
	}
	sort.Strings(tps)
	sort.Strings(tns)
	var triggers []string
	for _, k := range sortedKeys(readingCosts) {
		if t := readingCosts[k].trigger(); t != "" {
			triggers = append(triggers, t)
		}
	}
	var out []string
	for i := 0; i < len(tps); i += stride {
		c := tps[i]
		out = append(out, c)
		for _, t := range triggers {
			out = append(out, c+"\n"+t, t+"\n"+c)
		}
	}
	for i := 0; i < len(tns); i += stride * 4 {
		out = append(out, tns[i])
	}
	// CaseFold is the one layer stricterOf must not short-cut: on a BLOCK
	// tie caseFoldResult returns the folded reading's record when it is a
	// strict superset. These BLOCK as written and their folded reading adds
	// sec-block-etc-shadow, so a short cut there changes the record. Each
	// also runs behind triggers, so the layers above short-cut over it.
	for _, c := range []string{
		"rm -rf /; cat /ETC/SHADOW",
		"mkfs.ext4 /dev/sda1; cat /ETC/SHADOW",
		"rm -rf /; chmod 777 /ETC/SHADOW",
	} {
		out = append(out, c, "ls /tmp 2>/dev/null; "+c, `"ls" /tmp; `+c, c+"; /bin/ls /tmp")
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestReadingShortcut_DecidesAndRecordsAsTheFullEvaluation(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates every sampled command twice in four set-ups")
	}
	readingCostEngine(t) // the Windows skip
	full := os.Getenv("READING_SHORTCUT_FULL") != ""

	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	cmds := shortcutCorpus(merged, full)

	build := func(pol *Policy, mode string) *Engine {
		t.Helper()
		e, err := NewEngineWithAnalyzers(pol, 2)
		if err != nil {
			t.Fatal(err)
		}
		e.SetMode(mode)
		return e
	}

	// audit-only with a self-protection keep: a stand-in for the hook's keep
	// (mcp.ShellSelfProtectionKeep, which internal/policy cannot import) that
	// keeps a BLOCK any sp- rule decided.
	keepEngine := build(merged, "audit-only")
	keepEngine.SetSelfProtectionKeep(func(_ string, rules, _ []string) (bool, string) {
		for _, id := range rules {
			if strings.HasPrefix(id, "sp-") {
				return true, ""
			}
		}
		return false, ""
	})

	// audit-only with enforce_rules listing every other BLOCK rule, so some
	// as-written BLOCKs stand, others are lowered, and a reading can match a
	// listed rule the as-written text does not.
	var blockIDs []string
	for _, r := range merged.Rules {
		if r.Decision == DecisionBlock {
			blockIDs = append(blockIDs, r.ID)
		}
	}
	sort.Strings(blockIDs)
	var listed RuleIDList
	for i := 0; i < len(blockIDs); i += 2 {
		listed = append(listed, blockIDs[i])
	}
	enforcePol := *merged
	enforcePol.EnforceRules = listed

	// #4748: only the home-tilde reading resolves `~<login>/`, so in
	// audit-only only the rewritten reading's keep sees the self-protection
	// rule, and it raises the as-written reading's lowered BLOCK.
	home := absPath("/zzhome/zzme")
	testhome.Set(t, home)
	t.Cleanup(SetTildeAccountLookupForTest(func() (string, string) { return "zzme", home }))
	tiePol := DefaultPolicy()
	tiePol.Defaults.ProtectedPaths = append(tiePol.Defaults.ProtectedPaths, "~/.zzcred/**")
	tiePol.Rules = append(tiePol.Rules, Rule{ID: "zz-sp-block", Match: Match{CommandRegex: `touch\s+~/\.zzsp\b`}, Decision: DecisionBlock, Reason: "self-protection stand-in"})
	tieKeep := func(_ string, rules, _ []string) (bool, string) {
		for _, id := range rules {
			if id == "zz-sp-block" {
				return true, ""
			}
		}
		return false, ""
	}
	tieAudit := build(tiePol, "audit-only")
	tieAudit.SetSelfProtectionKeep(tieKeep)
	tieEnforce := build(tiePol, "enforce")
	tieEnforce.SetSelfProtectionKeep(tieKeep)
	var tieCmds []string
	for _, c := range []string{
		"touch ~zzme/.zzsp",
		"cat ~/.zzcred/k; touch ~zzme/.zzsp",
		"cat ~/.zzcred/k; touch ~other/.zzsp",
		"cat ~/.zzcred/k; touch ~zzme/.zzplain",
		"cat ~/.zzcred/k",
		"rm -rf /; touch ~zzme/.zzsp",
		"touch ~zzme/.zzsp 2>/dev/null; cat ~/.zzcred/k",
		`"touch" ~zzme/.zzsp; cat ~/.zzcred/k`,
	} {
		tieCmds = append(tieCmds, c, "ls /tmp 2>/dev/null; "+c, c+"; /bin/ls /tmp")
	}

	// A REQUIRE_APPROVAL default (configs/default_policy.yaml's), so the
	// corpus carries results ranked between AUDIT and BLOCK, which the short
	// cut must not take for a BLOCK.
	approvalPol := *merged
	approvalPol.Defaults.Decision = DecisionRequireApproval

	configs := []shortcutConfig{
		{"enforce", build(merged, "enforce"), cmds},
		{"enforce, REQUIRE_APPROVAL default", build(&approvalPol, "enforce"), cmds},
		{"audit-only, self-protection keep", keepEngine, cmds},
		{"audit-only, enforce_rules", build(&enforcePol, "audit-only"), cmds},
		{"#4748 tie, audit-only", tieAudit, tieCmds},
		{"#4748 tie, enforce", tieEnforce, tieCmds},
	}

	compared, cut := 0, 0
	for _, cfg := range configs {
		for _, c := range cfg.cmds {
			lazy, eager, nLazy, nEager := evalBothWays(cfg.engine, c)
			compared++
			if nLazy < nEager {
				cut++
			}
			if !reflect.DeepEqual(lazy, eager) {
				t.Errorf("%s: %q: the short cut changed the result.\nshort cut: %s (original %q) %v %v kept=%+v\nfull:      %s (original %q) %v %v kept=%+v",
					cfg.name, c, lazy.Decision, lazy.OriginalDecision, lazy.TriggeredRules, lazy.Notes, lazy.kept,
					eager.Decision, eager.OriginalDecision, eager.TriggeredRules, eager.Notes, eager.kept)
			}
		}
	}
	t.Logf("compared %d evaluations in %d set-ups; the short cut saved full evaluations in %d of them", compared, len(configs), cut)
	// Denominators: a comparison over commands the short cut never reached
	// would pass whatever stricterOf did.
	if compared < 500 {
		t.Errorf("compared only %d evaluations: the corpus is broken", compared)
	}
	if cut < compared/10 {
		t.Errorf("the short cut saved work in only %d of %d evaluations: the corpus no longer exercises it", cut, compared)
	}
}

// TestReadingShortcut_CaseFoldKeepsTheFoldedRecord: CaseFold is the layer
// stricterOf must not short-cut. On a BLOCK tie caseFoldResult returns the
// folded reading's record when it is a strict superset, so a command that
// BLOCKs as written and reads a path in another case keeps the rule that
// only the folded spelling matches. The equivalence test compares against
// the eager switch and cannot see a short cut written into the layer by
// hand; this pins the record itself.
func TestReadingShortcut_CaseFoldKeepsTheFoldedRecord(t *testing.T) {
	readingCostEngine(t) // the Windows skip
	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(merged, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"rm -rf /; cat /ETC/SHADOW", "mkfs.ext4 /dev/sda1; cat /ETC/SHADOW"} {
		n := normalize.NormalizeCommand(c, readingCostCwd)
		r := e.EvaluateWithParsedCwd(c, n.Paths, n.Parsed, readingCostCwd)
		found := false
		for _, id := range r.TriggeredRules {
			found = found || id == "sec-block-etc-shadow"
		}
		if r.Decision != DecisionBlock || !found {
			t.Errorf("%q decided %s %v; want BLOCK naming sec-block-etc-shadow, which only the case-folded reading matches", c, r.Decision, r.TriggeredRules)
		}
	}
}

// TestReadingShortcut_LoweredBlockIsNotCut: an audit-only BLOCK that was
// lowered (AUDIT, OriginalDecision BLOCK) must still evaluate the rewritten
// reading, whose keep can raise it (#4748). A short cut on the pre-downgrade
// decision would return the lowered AUDIT here.
func TestReadingShortcut_LoweredBlockIsNotCut(t *testing.T) {
	lowered := EvalResult{Decision: DecisionAudit, OriginalDecision: DecisionBlock, TriggeredRules: []string{"a"}}
	raised := EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"b"}}
	called := false
	got := stricterOf(lowered, func() EvalResult { called = true; return raised })
	if !called {
		t.Fatal("stricterOf skipped the reading after a lowered BLOCK")
	}
	if want := stricterResult(lowered, raised); !reflect.DeepEqual(got, want) {
		t.Fatalf("stricterOf = %+v, want stricterResult's %+v", got, want)
	}
	standing := EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"a"}}
	called = false
	if got := stricterOf(standing, func() EvalResult { called = true; return raised }); called || !reflect.DeepEqual(got, standing) {
		t.Fatalf("stricterOf after a standing BLOCK: called=%v got %+v; want the BLOCK, reading not evaluated", called, got)
	}
}
