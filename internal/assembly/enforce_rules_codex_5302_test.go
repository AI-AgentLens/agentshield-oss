package assembly

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
	"gopkg.in/yaml.v3"
)

// Codex finding 2 on 022cd7a4: a listed protected-path BLOCK on a tool call
// must stand when the rule readings tied. Two BLOCK rules for the same read
// tool, one matching every call and one only the lowercase path, and a
// mixed-case path: the as-written and case-folded readings tie, so the tie
// rule records both rules as deciders; the customer protected-path check then
// adds its own BLOCK. protected-path decided a BLOCK, so listing it keeps the
// call's BLOCK.
const codex5302TiePolicy = `defaults:
  decision: AUDIT
rules:
  - id: zz5302-every-read
    match:
      tool_name: read_file
    decision: BLOCK
    reason: "zz5302: every read"
  - id: zz5302-lower-read
    match:
      tool_name: read_file
      argument_patterns:
        path: "/tmp/zz5302-held/*"
    decision: BLOCK
    reason: "zz5302: the lowercase held path"
`

func TestMCPEvaluator_ListedProtectedPathAfterAReadingTie_5302(t *testing.T) {
	testhome.Set(t, t.TempDir())
	ev := func(list []string) *mcp.PolicyEvaluator {
		var p mcp.MCPPolicy
		if err := yaml.Unmarshal([]byte(codex5302TiePolicy), &p); err != nil {
			t.Fatal(err)
		}
		return MCPEvaluator(&p, policy.ToolCallInputs{ProtectedPaths: []string{"/tmp/zz5302-held/**"}, EnforceRules: list}, "")
	}
	args := map[string]interface{}{"path": "/tmp/ZZ5302-HELD/x"}
	enf := er5302ToolVerdict(ev(nil), "enforce", "read_file", args)
	if enf.Decision != policy.DecisionBlock || !slices.Contains(enf.TriggeredRules, policy.ProtectedPathRuleID) {
		t.Fatalf("setup: enforce mode %s %v; want BLOCK naming %s", enf.Decision, enf.TriggeredRules, policy.ProtectedPathRuleID)
	}
	if lower := er5302ToolVerdict(ev(nil), "enforce", "read_file", map[string]interface{}{"path": "/tmp/zz5302-held/x"}); !slices.Contains(lower.TriggeredRules, "zz5302-lower-read") {
		t.Fatalf("setup: the lowercase rule does not fire on the lowercase path: %v", lower.TriggeredRules)
	}
	got := er5302ToolVerdict(ev([]string{policy.ProtectedPathRuleID}), "audit-only", "read_file", args)
	if !er5302ToolKept(got, policy.ProtectedPathRuleID) {
		t.Errorf("%s listed: %s (original %q) %v; want the BLOCK kept for it", policy.ProtectedPathRuleID, got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
	// Control: nothing that decided is listed.
	if got := er5302ToolVerdict(ev([]string{"zz5302-unrelated"}), "audit-only", "read_file", args); got.Decision != policy.DecisionAudit || got.OriginalDecision != policy.DecisionBlock {
		t.Errorf("control: %s (original %q) %v; want AUDIT with original BLOCK", got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
}
