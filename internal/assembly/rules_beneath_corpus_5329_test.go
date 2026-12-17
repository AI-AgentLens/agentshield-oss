package assembly

import (
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5329 over the shell corpus (testdata.AllTestCases, the commands
// TestAccuracy and TestPipeline_AllKingdoms grade), on the shipped packs,
// through the engine every surface builds, with normalize's argv paths so the
// protected-path check is in play (the accuracy runner passes none). Each
// command is evaluated in enforce mode, in audit-only mode with no list, and
// in audit-only mode with a list naming every rule id a BLOCK can carry.
//
// EvaluateLiteralDollar is the outermost reading layer: its result is the
// record the engine made before #5329, and EvaluateWithParsedCwd is that
// result with the rules beneath appended. The ratchet holds:
//
//   - enforce mode: the two are the same result, field for field;
//   - audit-only: the decision, original decision and notes are the same; the
//     earlier rules, reasons and taxonomy refs are a prefix of the new ones;
//     the added rules come with one reason each, name no rule already on the
//     record, no record label, and no pack rule whose decision is not BLOCK;
//     and rules are added only to a record the protected-path check decided.
//
// Floors on the rows the path check decided and on the rows that gained a
// rule keep a vacuous pass from going green. The sweep takes every command
// (7,171 on 2026-12-10), on GOMAXPROCS goroutines: about 40 s on an 8-core
// Mac.

// rb5329Exported is r's serialized fields, the record every surface reads.
func rb5329Exported(r policy.EvalResult) []any {
	return []any{r.Decision, r.OriginalDecision, r.TriggeredRules, r.Reasons, r.TaxonomyRefs, r.Explanation, r.Notes}
}

// rb5329PathDecided reports whether the path check decided r before the
// pipeline: protected-path is its first rule, or the first after the
// self-protection lead.
func rb5329PathDecided(r policy.EvalResult) bool {
	rules := r.TriggeredRules
	if len(rules) > 1 && rules[0] == policy.SelfProtectRuleID {
		rules = rules[1:]
	}
	return len(rules) > 0 && rules[0] == policy.ProtectedPathRuleID &&
		(r.Decision == policy.DecisionBlock || r.OriginalDecision == policy.DecisionBlock)
}

func rb5329IsPrefix(short, long []string) bool {
	return len(short) <= len(long) && slices.Equal(short, long[:len(short)])
}

// rb5329Sweep calls work(i) for every i below n, on GOMAXPROCS goroutines.
func rb5329Sweep(n int, work func(i int)) {
	var next atomic.Int64
	next.Store(-1)
	var wg sync.WaitGroup
	for w := 0; w < runtime.GOMAXPROCS(0); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := int(next.Add(1)); i < n; i = int(next.Add(1)) {
				work(i)
			}
		}()
	}
	wg.Wait()
}

func TestRulesBeneathProtectedPath_CorpusRatchet_5329(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus sweep")
	}
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	var cmds []string
	for _, tc := range testdata.AllTestCases() {
		if strings.TrimSpace(tc.Command) != "" {
			cmds = append(cmds, tc.Command)
		}
	}
	type input struct {
		paths  []string
		parsed *analyzer.ParsedCommand
	}
	ins := make([]input, len(cmds))
	rb5329Sweep(len(cmds), func(i int) {
		n := normalize.NormalizeCommand(cmds[i], home)
		ins[i] = input{n.Paths, n.Parsed}
	})
	// sweep evaluates every command on e, both ways, in parallel: the engine
	// is safe for concurrent use (shield-server relies on it). before is the
	// outermost reading layer's record, EvaluateDryRun's (#5364).
	sweep := func(e *policy.Engine) (before, after []policy.EvalResult) {
		before, after = make([]policy.EvalResult, len(cmds)), make([]policy.EvalResult, len(cmds))
		rb5329Sweep(len(cmds), func(i int) {
			before[i] = e.EvaluateDryRun(cmds[i], ins[i].paths, ins[i].parsed, home, policy.DryRunStricter)
			after[i] = e.EvaluateWithParsedCwd(cmds[i], ins[i].paths, ins[i].parsed, home)
		})
		return before, after
	}

	// Enforce mode, and the ids its BLOCKs carry for the full list.
	pol := er5302CorpusPolicy(t, nil)
	decisionOf := map[string]policy.Decision{}
	listed := map[string]bool{}
	for _, r := range pol.Rules {
		decisionOf[r.ID] = r.Decision
		if r.Decision == policy.DecisionBlock {
			listed[r.ID] = true
		}
	}
	enfPathDecided := 0
	enfBefore, enfAfter := sweep(er5302CorpusEngine(t, "enforce", nil))
	for i, cmd := range cmds {
		before, after := enfBefore[i], enfAfter[i]
		if !reflect.DeepEqual(after, before) {
			t.Errorf("enforce mode changed %q:\n  got  %+v\n  want %+v", cmd, after, before)
		}
		if after.Decision == policy.DecisionBlock {
			for _, id := range after.TriggeredRules {
				listed[id] = true
			}
		}
		if rb5329PathDecided(after) {
			enfPathDecided++
		}
	}
	var all []string
	for id := range listed {
		all = append(all, id)
	}
	slices.Sort(all)

	for _, c := range []struct {
		name string
		list []string
	}{{"no list", nil}, {"every BLOCK id listed", all}} {
		befores, afters := sweep(er5302CorpusEngine(t, "audit-only", c.list))
		pathDecided, appended, kept, rulesAdded := 0, 0, 0, 0
		for i, cmd := range cmds {
			before, after := befores[i], afters[i]
			if after.Decision != before.Decision || after.OriginalDecision != before.OriginalDecision || !reflect.DeepEqual(after.Notes, before.Notes) {
				t.Errorf("%s, %q: %s (original %q); before the append %s (%q)", c.name, cmd, after.Decision, after.OriginalDecision, before.Decision, before.OriginalDecision)
				continue
			}
			if !rb5329IsPrefix(before.TriggeredRules, after.TriggeredRules) || !rb5329IsPrefix(before.Reasons, after.Reasons) || !rb5329IsPrefix(before.TaxonomyRefs, after.TaxonomyRefs) {
				t.Errorf("%s, %q: record %v %q %v does not extend %v %q %v", c.name, cmd, after.TriggeredRules, after.Reasons, after.TaxonomyRefs, before.TriggeredRules, before.Reasons, before.TaxonomyRefs)
				continue
			}
			if rb5329PathDecided(before) {
				pathDecided++
			}
			added := after.TriggeredRules[len(before.TriggeredRules):]
			if len(added) == 0 {
				if !reflect.DeepEqual(rb5329Exported(after), rb5329Exported(before)) {
					t.Errorf("%s, %q: nothing added, yet the record changed:\n  got  %+v\n  want %+v", c.name, cmd, after, before)
				}
				continue
			}
			appended++
			rulesAdded += len(added)
			if after.Decision == policy.DecisionBlock {
				kept++
			}
			if !rb5329PathDecided(before) {
				t.Errorf("%s, %q: %v added to a record the path check did not decide: %v", c.name, cmd, added, before.TriggeredRules)
			}
			if len(after.Reasons)-len(before.Reasons) != len(added) {
				t.Errorf("%s, %q: %d rules added with %d reasons", c.name, cmd, len(added), len(after.Reasons)-len(before.Reasons))
			}
			for j, id := range added {
				switch {
				case slices.Contains(before.TriggeredRules, id) || slices.Contains(added[:j], id):
					t.Errorf("%s, %q: %s added twice: %v", c.name, cmd, id, after.TriggeredRules)
				case id == policy.SelfProtectRuleID || id == policy.EnforceRulesRuleID || id == policy.ProtectedPathConsumerRuleID:
					t.Errorf("%s, %q: the record label %s added as a rule", c.name, cmd, id)
				case decisionOf[id] != "" && decisionOf[id] != policy.DecisionBlock:
					t.Errorf("%s, %q: %s added, a %s rule", c.name, cmd, id, decisionOf[id])
				}
			}
		}
		// Floors, measured 2026-12-10: 7,171 commands; 209 rows the path check
		// decided and rules added on 174 of them with the community and premium
		// packs, 201 and 154 with the community packs alone (an OSS tree).
		if len(cmds) < 5000 || pathDecided < 150 || appended < 100 || enfPathDecided < 150 {
			t.Fatalf("%s: %d commands, %d decided by the path check (%d in enforce mode), %d gained rules; the sweep is vacuous", c.name, len(cmds), pathDecided, enfPathDecided, appended)
		}
		if c.list != nil && kept != appended {
			t.Errorf("%s: %d of %d rows that gained rules are kept BLOCKs; with protected-path listed every one is", c.name, kept, appended)
		}
		t.Logf("%s: %d commands, %d decided by the path check, %d gained %d rules (%d of them kept BLOCKs)", c.name, len(cmds), pathDecided, appended, rulesAdded, kept)
	}
}
