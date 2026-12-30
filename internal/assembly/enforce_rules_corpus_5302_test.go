package assembly

import (
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/mcp/scenarios"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5302 over the existing shell corpus (testdata.AllTestCases, the cases
// TestAccuracy and TestPipeline_AllKingdoms grade), on the shipped packs, through the
// engine every surface builds:
//
//   - enforce mode reads nothing from the list: every record is the same,
//     field for field, with and without one;
//   - the list only raises: in audit-only mode a decision with a list is
//     never below the decision without it, and where they differ, the one
//     with the list is BLOCK and enforce mode BLOCKs too (it never reaches
//     above enforce);
//   - with every id an enforce-mode BLOCK names listed, audit-only decides
//     exactly what enforce mode decides;
//   - a BLOCK whose enforce-mode record names a listed rule is kept.
//
// The no-list half of no-op equivalence is every existing corpus test, which
// builds its policy without the key.
//
// Both sweeps take every er5302ShellStride-th command and every
// er5302MCPStride-th call, from the first, so CI pays about a quarter of a
// minute for them (the full sweeps took 42 s and 113 s on a 2026 Mac). Set
// AGENTSHIELD_5302_FULL_SWEEP=1 to sweep every command and call.

const (
	er5302ShellStride = 4
	er5302MCPStride   = 8
)

// er5302Sample keeps every stride-th element of xs, from the first, or all of
// them when AGENTSHIELD_5302_FULL_SWEEP=1.
func er5302Sample[T any](t *testing.T, xs []T, stride int) []T {
	t.Helper()
	if os.Getenv("AGENTSHIELD_5302_FULL_SWEEP") == "1" {
		return xs
	}
	var out []T
	for i := 0; i < len(xs); i += stride {
		out = append(out, xs[i])
	}
	return out
}

func er5302CorpusPolicy(t *testing.T, list []string) *policy.Policy {
	t.Helper()
	pol, _, err := policy.LoadPacks("../../packs", policy.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	pol.EnforceRules = list
	return pol
}

func er5302CorpusEngine(t *testing.T, mode string, list []string) *policy.Engine {
	t.Helper()
	e, err := ShellEngine(er5302CorpusPolicy(t, list), 2, mode)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func er5302Rank(d policy.Decision) int {
	switch d {
	case policy.DecisionAllow:
		return 0
	case policy.DecisionAudit:
		return 1
	case policy.DecisionRequireApproval:
		return 2
	case policy.DecisionBlock:
		return 3
	}
	return -1
}

func TestShellEngine_EnforceRules_CorpusProperties_5302(t *testing.T) {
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
	cmds = er5302Sample(t, cmds, er5302ShellStride)
	eval := func(e *policy.Engine, cmd string) policy.EvalResult {
		n := normalize.NormalizeCommand(cmd, home)
		return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, home)
	}

	enf := er5302CorpusEngine(t, "enforce", nil)
	aud := er5302CorpusEngine(t, "audit-only", nil)
	enfR := make([]policy.EvalResult, len(cmds))
	audR := make([]policy.EvalResult, len(cmds))
	seen := map[string]bool{}
	for i, cmd := range cmds {
		enfR[i], audR[i] = eval(enf, cmd), eval(aud, cmd)
		if enfR[i].Decision == policy.DecisionBlock {
			for _, id := range enfR[i].TriggeredRules {
				seen[id] = true
			}
		}
	}
	var all []string
	for id := range seen {
		all = append(all, id)
	}
	sort.Strings(all)
	var half []string
	for i, id := range all {
		if i%2 == 0 {
			half = append(half, id)
		}
	}
	if len(all) < 50 || len(cmds) < 1000 {
		t.Fatalf("only %d rule ids in enforce-mode BLOCKs over %d commands; the sweep is vacuous", len(all), len(cmds))
	}

	enfAll := er5302CorpusEngine(t, "enforce", all)
	audHalf := er5302CorpusEngine(t, "audit-only", half)
	audAll := er5302CorpusEngine(t, "audit-only", all)
	var keptHalf, loweredHalf, keptAll, ledByOther int
	for i, cmd := range cmds {
		e, a := enfR[i], audR[i]
		if got := eval(enfAll, cmd); !reflect.DeepEqual(got, e) {
			t.Errorf("enforce mode with every id listed changed %q:\n  got  %+v\n  want %+v", cmd, got, e)
		}

		h := eval(audHalf, cmd)
		if er5302Rank(h.Decision) < er5302Rank(a.Decision) {
			t.Errorf("%q: audit-only with a list decides %s, below %s without it", cmd, h.Decision, a.Decision)
		}
		if h.Decision != a.Decision && (h.Decision != policy.DecisionBlock || e.Decision != policy.DecisionBlock || a.OriginalDecision != policy.DecisionBlock) {
			t.Errorf("%q: the list moved %s (original %q) to %s; enforce mode decides %s", cmd, a.Decision, a.OriginalDecision, h.Decision, e.Decision)
		}
		// A BLOCK record always names a rule that decided it, but it can also
		// name rules that only recorded (a raise onto an AUDIT record), so
		// "the record names a listed rule" does not mean a listed rule
		// decided. When every rule on the record is listed, one that decided
		// is, and the BLOCK must be kept.
		if e.Decision == policy.DecisionBlock && h.Decision != policy.DecisionBlock && len(e.TriggeredRules) > 0 &&
			!slices.ContainsFunc(e.TriggeredRules, func(id string) bool { return !slices.Contains(half, id) }) {
			t.Errorf("%q: every rule of enforce mode's BLOCK %v is listed, audit-only with the list decides %s", cmd, e.TriggeredRules, h.Decision)
		}
		switch {
		case h.Decision == policy.DecisionBlock && a.Decision != policy.DecisionBlock:
			keptHalf++
			// The record is enforce mode's, then the marker: the rule that
			// decided stays first, with its reason and taxonomy. Only under a
			// protected-path BLOCK do rules follow the marker, the ones that
			// decided BLOCK beneath it, with their refs after enforce mode's
			// (#5329; checked in rules_beneath_corpus_5329_test.go). And when
			// a reading layer's tie kept the BLOCK for listed rules another
			// reading decided, enforce mode's record does not name them: they
			// lead, each with its reason and node, before enforce mode's
			// (#5374).
			n := slices.Index(h.TriggeredRules, policy.EnforceRulesRuleID)
			lead := 0
			for lead < n && slices.Contains(half, h.TriggeredRules[lead]) && !slices.Contains(e.TriggeredRules, h.TriggeredRules[lead]) {
				lead++
			}
			refs := h.TaxonomyRefs
			if lead > 0 {
				// The leading rules' nodes come first, and enforce mode's can
				// be among them: keep enforce mode's, in their order.
				refs = slices.DeleteFunc(slices.Clone(refs), func(ref string) bool { return !slices.Contains(e.TaxonomyRefs, ref) })
			}
			beneath := n >= 0 && (n < len(h.TriggeredRules)-1 || len(refs) > len(e.TaxonomyRefs))
			if n < 1 || n >= len(h.Reasons) || !reflect.DeepEqual(h.TriggeredRules[lead:n], e.TriggeredRules) ||
				!reflect.DeepEqual(h.Reasons[lead:n], e.Reasons) || !rb5329IsPrefix(e.TaxonomyRefs, refs) ||
				beneath && e.TriggeredRules[0] != policy.ProtectedPathRuleID {
				t.Errorf("%q: kept by the list with record %v %v; want enforce mode's %v %v, then %s", cmd, h.TriggeredRules, h.TaxonomyRefs, e.TriggeredRules, e.TaxonomyRefs, policy.EnforceRulesRuleID)
			}
			if lead > 0 {
				ledByOther++
			}
		case h.Decision == policy.DecisionAudit && h.OriginalDecision == policy.DecisionBlock:
			loweredHalf++
		}

		full := eval(audAll, cmd)
		if full.Decision != e.Decision {
			t.Errorf("%q: with every id listed audit-only decides %s (original %q); enforce mode %s %v", cmd, full.Decision, full.OriginalDecision, e.Decision, e.TriggeredRules)
		}
		if full.Decision == policy.DecisionBlock && a.Decision != policy.DecisionBlock {
			keptAll++
		}
	}
	// Positive controls: the half list kept some BLOCKs and lowered others.
	if keptHalf == 0 || loweredHalf == 0 || keptAll == 0 {
		t.Fatalf("kept %d and lowered %d with half the ids listed, kept %d with all; the sweep must reach both", keptHalf, loweredHalf, keptAll)
	}
	t.Logf("%d commands, %d ids; half listed: %d kept (%d led by a listed rule another reading decided), %d lowered; all listed: %d kept", len(cmds), len(all), keptHalf, ledByOther, loweredHalf, keptAll)
}

// The same properties over the existing MCP scenario corpus
// (scenarios.AllScenarios, which TestMCPScenarios grades), each tool call
// evaluated as shield-server evaluates it (wire and bare names, then
// value_limits), on the community and premium MCP packs, and the mode applied
// as the hook's tool path, mcp-eval and shield-server apply it
// (ApplyModeKeepingSelfProtection) by an evaluator holding the list under
// test.
func TestMCPEvaluator_EnforceRules_CorpusProperties_5302(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus sweep")
	}
	testhome.Set(t, t.TempDir())
	pol, _, err := mcp.LoadMCPPacks("../../packs/community/mcp", mcp.DefaultMCPPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if merged, _, err := mcp.LoadMCPPacks("../../packs/premium/mcp", pol); err == nil {
		pol = merged
	}
	type call struct {
		tool string
		args map[string]interface{}
	}
	var calls []call
	for _, sc := range scenarios.AllScenarios() {
		if sc.ToolName != "" {
			calls = append(calls, call{sc.ToolName, sc.Arguments})
		}
	}
	calls = er5302Sample(t, calls, er5302MCPStride)
	raw := func(ev *mcp.PolicyEvaluator, c call) mcp.MCPEvalResult {
		r := ev.EvaluateToolCall(c.tool, c.args)
		if bare, ok := mcp.BareToolName(c.tool); ok {
			r = mcp.PreferBlockingBareResult(r, ev.EvaluateToolCall(bare, c.args))
		}
		r, _ = ev.ApplyValueLimits(r, c.tool, c.args)
		return r
	}
	ev0 := MCPEvaluator(pol, policy.ToolCallInputs{}, "")
	raw0 := make([]mcp.MCPEvalResult, len(calls))
	seen := map[string]bool{}
	for i, c := range calls {
		raw0[i] = raw(ev0, c)
		if raw0[i].Decision == policy.DecisionBlock {
			for _, id := range raw0[i].TriggeredRules {
				seen[id] = true
			}
		}
	}
	var all, half []string
	for id := range seen {
		all = append(all, id)
	}
	sort.Strings(all)
	for i, id := range all {
		if i%2 == 0 {
			half = append(half, id)
		}
	}
	if len(all) < 50 || len(calls) < 500 {
		t.Fatalf("only %d rule ids in enforce-mode BLOCKs over %d calls; the sweep is vacuous", len(all), len(calls))
	}
	evAll := MCPEvaluator(pol, policy.ToolCallInputs{EnforceRules: all}, "")
	evHalf := MCPEvaluator(pol, policy.ToolCallInputs{EnforceRules: half}, "")
	same := func(a, b mcp.MCPEvalResult) bool {
		return a.Decision == b.Decision && a.OriginalDecision == b.OriginalDecision && reflect.DeepEqual(a.TriggeredRules, b.TriggeredRules) &&
			reflect.DeepEqual(a.Reasons, b.Reasons) && reflect.DeepEqual(a.AllTaxonomyRefs(), b.AllTaxonomyRefs())
	}
	var keptHalf, loweredHalf int
	for i, c := range calls {
		r0 := raw0[i]
		// The list is read only where the mode is applied, so the verdict
		// before it is re-evaluated with the list on every tenth call only
		// (the sweep's cost is its evaluations).
		rAll := r0
		if i%10 == 0 {
			rAll = raw(evAll, c)
		}
		e := ev0.ApplyModeKeepingSelfProtection(r0, "enforce", c.tool, c.args)
		if got := evAll.ApplyModeKeepingSelfProtection(rAll, "enforce", c.tool, c.args); !same(got, e) {
			t.Errorf("%s: enforce mode with every id listed %+v; without %+v", c.tool, got, e)
		}
		a := ev0.ApplyModeKeepingSelfProtection(r0, "audit-only", c.tool, c.args)
		h := evHalf.ApplyModeKeepingSelfProtection(r0, "audit-only", c.tool, c.args)
		if er5302Rank(h.Decision) < er5302Rank(a.Decision) {
			t.Errorf("%s %v: audit-only with a list decides %s, below %s", c.tool, c.args, h.Decision, a.Decision)
		}
		if h.Decision != a.Decision && (h.Decision != policy.DecisionBlock || e.Decision != policy.DecisionBlock) {
			t.Errorf("%s %v: the list moved %s to %s; enforce mode decides %s", c.tool, c.args, a.Decision, h.Decision, e.Decision)
		}
		if h.Decision == policy.DecisionBlock && a.Decision != policy.DecisionBlock {
			keptHalf++
		} else if h.OriginalDecision == policy.DecisionBlock {
			loweredHalf++
		}
		if full := evAll.ApplyModeKeepingSelfProtection(rAll, "audit-only", c.tool, c.args); full.Decision != e.Decision {
			t.Errorf("%s %v: with every id listed audit-only decides %s; enforce mode %s %v", c.tool, c.args, full.Decision, e.Decision, e.TriggeredRules)
		}
	}
	if keptHalf == 0 || loweredHalf == 0 {
		t.Fatalf("kept %d, lowered %d with half the ids listed; the sweep must reach both", keptHalf, loweredHalf)
	}
	t.Logf("%d tool calls, %d ids; half listed: %d kept, %d lowered", len(calls), len(all), keptHalf, loweredHalf)
}
