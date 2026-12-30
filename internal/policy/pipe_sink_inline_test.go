package policy

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// TestPipeSinkRules_InlineCasesThroughPipeline runs the inline tests of the
// rules that ask whether a pipe target runs its stdin (#5494, #5384, #4549).
// TestRuleYAMLTests skips them: a structural or stateful match is read by the
// analyzer pipeline only.
func TestPipeSinkRules_InlineCasesThroughPipeline(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // two of the three rules are premium
	// #5296: an inline program that runs stdin itself is another rule's case.
	const otherRules = `go build ./... 2>&1 | python3 -c "import sys; exec(sys.stdin.read())"`

	want := map[string]bool{
		"ts-struct-block-pipe-to-shell":  true,
		"ts-block-build-output-to-shell": true,
		"ts-sf-block-download-execute":   true,
	}
	cases := 0
	for _, rule := range loadAllRules(t) {
		if !want[rule.ID] {
			continue
		}
		delete(want, rule.ID)
		engine, err := NewEngineWithAnalyzers(&Policy{Rules: []Rule{rule}}, 2)
		if err != nil {
			t.Fatal(err)
		}
		check := func(cmd string, fires bool) {
			cases++
			got := slices.Contains(engine.Evaluate(cmd, nil).TriggeredRules, rule.ID)
			if got != fires {
				t.Errorf("%s fires = %v, want %v on:\n  %s", rule.ID, got, fires, cmd)
			}
		}
		for _, cmd := range rule.Tests.TP {
			if cmd != otherRules {
				check(cmd, true)
			}
		}
		for _, cmd := range rule.Tests.TN {
			check(cmd, false)
		}
	}
	if len(want) > 0 || cases < 80 {
		t.Fatalf("vacuous: rules not found %v, %d cases", want, cases)
	}
}

// A text recovered from inside another command does not show what that command
// wrote or redirected, so both questions keep main's answer there (ADR-023).
// The last row is the same text on its own: what the outer command hides.
func TestPipeSinkRules_RecoveredTextKeepsTheFinding(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	const id = "zz-build-to-shell"
	engine, err := NewEngineWithAnalyzers(&Policy{Defaults: Defaults{Decision: DecisionAudit}, Rules: []Rule{{
		ID: id, Decision: DecisionBlock, Reason: "test",
		Match: Match{Structural: &StructuralMatch{
			PipeFrom: []string{"npm"}, PipeTo: []string{"bash"}, PipeToRunsStdin: true,
		}},
	}}}, 2)
	if err != nil {
		t.Fatal(err)
	}
	for cmd, want := range map[string]bool{
		"echo a > s.sh; bash -c 'npm test | bash s.sh'":              true,
		"echo a > s.sh; echo 'npm test | bash s.sh' | bash":          true,
		"bash -c 'npm test | cat; cat log | bash' > log":             true,
		"cat() { tee log; }; eval 'npm test | cat; tail log | bash'": true,
		"echo a > s.sh; bash -c 'npm test | /bin/bash s.sh'":         true,
		"npm test | bash s.sh":                                       false,
	} {
		if got := slices.Contains(engine.EvaluateDryRun(cmd, nil, nil, "", DryRunStricter).TriggeredRules, id); got != want {
			t.Errorf("fires = %v, want %v on: %s", got, want, cmd)
		}
	}
}
