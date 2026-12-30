package policy

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// loopNested builds a nested text one level at a time, so only the dry run
// sees it: every text in the command itself is shallow.
func loopNested(levels, run string) string {
	return `s=a; for i in {1..` + levels + `}; do s="\$(echo $s)"; done; ` + run
}

// TestDryRun_NestedTextItRecoversIsStopped (#4788): a text past the nesting
// bound that only the dry run recovers stops the call. The dry run's recover
// keeps the as-written result on any other panic. Controls: 40 levels, and the
// dry run off.
func TestDryRun_NestedTextItRecoversIsStopped(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, regexOnly := dryRunEngines(t)
	stopped := func(e *Engine, cmd string, mode DryRunMode) bool {
		past := shellparse.GuardChainBound(cmd, func() { dryRunEval(e, cmd, mode) })
		return past != nil && past.Nesting != ""
	}
	for name, e := range map[string]*Engine{"pipeline": pipeline, "regex": regexOnly} {
		for _, run := range []string{
			`eval "echo $s"`,
			`bash -c "echo $s"`,
			`echo "echo $s" | bash`,
			`trap "echo $s" EXIT`,
			`echo "echo $s" | source /dev/stdin`,
			`echo "echo $s" > /tmp/zz-nest; bash /tmp/zz-nest`,
		} {
			if !stopped(e, loopNested("80", run), DryRunStricter) {
				t.Errorf("%s, %s: 80 levels built in a loop were not stopped", name, run)
			}
			if stopped(e, loopNested("40", run), DryRunStricter) {
				t.Errorf("%s, %s: control: 40 levels were stopped", name, run)
			}
			if stopped(e, loopNested("80", run), DryRunOff) {
				t.Errorf("%s, %s: control: stopped with the dry run off, so another reading saw it", name, run)
			}
		}
	}
}

// TestEvaluatePastNesting_NamesTheRuleThatDecided: the receipt names the rule
// that blocked, and no taxonomy node.
func TestEvaluatePastNesting_NamesTheRuleThatDecided(t *testing.T) {
	pipeline, _ := dryRunEngines(t)
	r := pipeline.EvaluatePastNesting("echo a", &shellparse.ChainTooLongError{Nesting: "nests"})
	if r.Decision != DecisionBlock || !slices.Equal(r.TriggeredRules, []string{shellparse.NestingRuleID}) || len(r.TaxonomyRefs) != 0 || r.Explanation == "" {
		t.Errorf("%s %v taxonomy %v explanation %q", r.Decision, r.TriggeredRules, r.TaxonomyRefs, r.Explanation)
	}
}
