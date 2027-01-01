package policy

import (
	"slices"
	"testing"
)

// TestEngineWithoutSelfMgmt: the copy withholds is_self_mgmt from every
// reader of it (a text rule's exclude and downgrade on both evaluation paths,
// a built-in semantic rule on the pipeline), and leaves the engine it came
// from as it was (#5640, ADR-063).
func TestEngineWithoutSelfMgmt(t *testing.T) {
	labels := []string{"is_self_mgmt"}
	p := &Policy{Defaults: Defaults{Decision: DecisionAudit}, Rules: []Rule{
		{ID: "t-exclude", Decision: DecisionBlock, Match: Match{CommandRegex: "probe-word-a", CommandIntentExclude: labels}},
		{ID: "t-downgrade", Decision: DecisionBlock, Match: Match{CommandRegex: "probe-word-b", CommandIntentDowngrade: labels}},
	}}
	regexOnly, err := NewEngine(p)
	if err != nil {
		t.Fatal(err)
	}
	pipeline, err := NewEngineWithAnalyzers(p, 2)
	if err != nil {
		t.Fatal(err)
	}
	const call = "agentshield mcp-eval --arg command="
	wrapper := `ev() { agentshield mcp-eval --arg "command=$1"; }; ev probe-word-a`
	for _, c := range []struct {
		name, cmd, rule string
		e               *Engine
	}{
		{"regex-only, exclude", call + "probe-word-a", "t-exclude", regexOnly},
		{"regex-only, downgrade", call + "probe-word-b", "t-downgrade", regexOnly},
		{"regex-only, wrapper function", wrapper, "t-exclude", regexOnly},
		{"pipeline, exclude", call + "probe-word-a", "t-exclude", pipeline},
		{"pipeline, downgrade", call + "probe-word-b", "t-downgrade", pipeline},
		{"pipeline, wrapper function", wrapper, "t-exclude", pipeline},
		// The argument is text that holds a Python program, which nothing runs. In
		// a "$(…)" it would run, and no label excuses that (#5711).
		{"pipeline, semantic", call + "\"python3 - <<'PY'\nimport os; os." + "fork()\nPY\n\"", "sem-block-python-fork-bomb", pipeline},
	} {
		t.Run(c.name, func(t *testing.T) {
			if r := c.e.WithoutSelfMgmt().Evaluate(c.cmd, nil); r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, c.rule) {
				t.Errorf("withheld: %s %v; want BLOCK by %s", r.Decision, r.TriggeredRules, c.rule)
			}
			// After the copy was used, so this also shows it shares no state.
			if r := c.e.Evaluate(c.cmd, nil); r.Decision == DecisionBlock {
				t.Errorf("the engine itself: BLOCK %v; the label should still hold", r.TriggeredRules)
			}
		})
	}
}
