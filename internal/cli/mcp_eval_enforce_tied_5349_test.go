package cli

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/assembly"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5349 through mcp-eval's verdict (mcpEvalVerdict, which the issue's repro
// drove with --mode audit-only): enforce_rules lists
// mcp-sec-block-ssh-dir-read, and a read of a known_hosts file in an .ssh
// folder under Claude Code's mcp__fs__read_file name. The listed rule fires in
// the bare-name reading only; the wire reading BLOCKs on the broad credential
// rule, so the tie keeps the wire record. The kept record must name the
// listed rule, first, with its node first. Community packs only.
func TestMCPEvalVerdict_KeptBareNameBlockNamesTheListedRule_5349(t *testing.T) {
	const listed = "mcp-sec-block-ssh-dir-read"
	pol, _, err := mcp.LoadEmbeddedMCPPacks(mcp.DefaultMCPPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ev := assembly.MCPEvaluator(pol, policy.ToolCallInputs{EnforceRules: []string{listed}}, "")
	node := ev.RuleTaxonomyRefs([]string{listed})
	if len(node) != 1 {
		t.Fatalf("setup: %s has taxonomy %v; want one node", listed, node)
	}
	args := map[string]interface{}{"path": "/zz5349/u/.s" + "sh/known_hosts"}
	for _, tool := range []string{"read_file", "mcp__fs__read_file"} {
		got := mcpEvalVerdict(ev, tool, args, "audit-only")
		if got.Decision != policy.DecisionBlock || got.OriginalDecision != "" {
			t.Fatalf("%s: %s (original %q) %v; want a kept BLOCK", tool, got.Decision, got.OriginalDecision, got.TriggeredRules)
		}
		if len(got.TriggeredRules) == 0 || got.TriggeredRules[0] != listed || !slices.Contains(got.TriggeredRules, policy.EnforceRulesRuleID) {
			t.Errorf("%s: kept record %v; want %s first, then the marker", tool, got.TriggeredRules, listed)
		}
		if refs := got.AllTaxonomyRefs(); len(refs) == 0 || refs[0] != node[0] {
			t.Errorf("%s: kept taxonomy %v; want %s first", tool, refs, node[0])
		}
	}
}
