package policy

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// The comment-end reading (#5638, ADR-061) on a synthetic policy: a command under
// a comment that ends in a backslash decides as the same command without it, and
// the reading never lowers a decision.
func TestEvaluateCommentEnd(t *testing.T) {
	pol := DefaultPolicy()
	pol.Rules = append(pol.Rules,
		Rule{ID: "zz-allow-echo", Match: Match{Structural: &StructuralMatch{Executable: []string{"zzecho"}}}, Decision: DecisionAllow, Reason: "zzecho"},
		Rule{ID: "zz-block-run", Match: Match{Structural: &StructuralMatch{Executable: []string{"zzrun"}}}, Decision: DecisionBlock, Reason: "zzrun"},
		// Reads the operands the shell never gives to zztool.
		Rule{ID: "zz-block-joined", Match: Match{Structural: &StructuralMatch{Executable: []string{"zztool"}, ArgsAny: []string{"zzoperand"}}}, Decision: DecisionBlock, Reason: "joined"},
	)
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, cmd string
		want      Decision
		rule      string
	}{
		{"control: no backslash", "zzecho a # note\nzzrun x", DecisionBlock, "zz-block-run"},
		{"the next line runs", "zzecho a # note \\\nzzrun x", DecisionBlock, "zz-block-run"},
		{"in a text a shell is given", "bash -c 'zzecho a # note \\\nzzrun x'", DecisionBlock, "zz-block-run"},
		{"computed program, on the next line", "zzecho a # note \\\nc=zzrun; $c x", DecisionBlock, "zz-block-run"},
		{"never lowers: the joined reading keeps its stop", "zztool # note \\\nzzoperand", DecisionBlock, "zz-block-joined"},
		{"a harmless next line", "zzecho a # note \\\nzzecho b", DecisionAllow, "zz-allow-echo"},
		{"a quoted hash: the line goes on", "zzecho '(#1)' \\\nzzrun", DecisionAllow, "zz-allow-echo"},
	} {
		n := normalize.NormalizeCommand(tc.cmd, "")
		got := engine.EvaluateWithParsedCwd(tc.cmd, n.Paths, n.Parsed, "")
		if got.Decision != tc.want || !has(got.TriggeredRules, tc.rule) {
			t.Errorf("%s: %v %v, want %v by %s", tc.name, got.Decision, got.TriggeredRules, tc.want, tc.rule)
		}
	}
}
