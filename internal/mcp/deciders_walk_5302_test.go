package mcp

import (
	"os"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp/scenarios"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// TestEveryToolCallBlockRecordsItsDeciders_5302: every tool-call BLOCK the
// evaluator and the value_limits pass decide, over the MCP scenario corpus
// on the shipped packs, wire and bare names, records which findings decided
// it (decidedBy). They need not all be on its record: a reading tie keeps
// one reading's record and counts the other's deciders too (tiedBlock), as
// the bare-name rows show. A BLOCK with none recorded is
// not kept in audit-only mode whatever is listed (blockDeciders), so a new
// raise site that forgets fails here rather than quietly under-keeping. The
// proxies' scanner chain is held to the same by
// TestProxyScannerChain_RaisesBlockOnlyThroughMarkBlock_5302.
func TestEveryToolCallBlockRecordsItsDeciders_5302(t *testing.T) {
	ev := newTestMCPEvaluator(t)
	ev.SetProtectedPaths([]string{"/tmp/zz5302-held/**"})
	var blocks int
	check := func(name string, r MCPEvalResult) {
		t.Helper()
		if r.Decision != policy.DecisionBlock {
			return
		}
		blocks++
		if len(r.decidedBy) == 0 {
			t.Errorf("%s: BLOCK %v with no deciders recorded", name, r.TriggeredRules)
			return
		}
		if !slices.ContainsFunc(r.decidedBy, func(id string) bool { return slices.Contains(r.TriggeredRules, id) }) {
			t.Errorf("%s: no decider %v is on the record %v", name, r.decidedBy, r.TriggeredRules)
		}
	}
	verdict := func(tool string, args map[string]interface{}) MCPEvalResult {
		r := ev.EvaluateToolCall(tool, args)
		if bare, ok := BareToolName(tool); ok {
			r = PreferBlockingBareResult(r, ev.EvaluateToolCall(bare, args))
		}
		r, _ = ev.ApplyValueLimits(r, tool, args)
		return r
	}
	// Every 8th scenario, wire and bare names, so CI pays seconds for it;
	// AGENTSHIELD_5302_FULL_SWEEP=1 walks them all (4,926 BLOCKs, 90 s).
	stride := 8
	if os.Getenv("AGENTSHIELD_5302_FULL_SWEEP") == "1" {
		stride = 1
	}
	for i, sc := range scenarios.AllScenarios() {
		if sc.ToolName != "" && i%stride == 0 {
			check(sc.ID, verdict(sc.ToolName, sc.Arguments))
			check(sc.ID+" as mcp__zz__", verdict("mcp__zz__"+sc.ToolName, sc.Arguments))
		}
	}
	// Each raise site outside the rule matcher, whatever the sample holds: a
	// blocked tool, the customer protected path alone and after a rule's
	// BLOCK, a value limit.
	check("blocked tool", verdict("execute_command", map[string]interface{}{"command": "ls"}))
	check("protected path", verdict("zz5302_unknown_reader", map[string]interface{}{"path": "/tmp/zz5302-held/x"}))
	check("protected path after a rule", verdict("read_file", map[string]interface{}{"path": "/tmp/zz5302-held/.s" + "sh/id_rsa"}))
	// The floor proves the walk reached the corpus. 300 is sized to the full
	// rule set. The open-source tree has no packs/premium/, so most scenarios
	// decide nothing there; its floor is that the walk checked a BLOCK at all,
	// which the raise-site rows above supply.
	floor := 300
	if !ossbuild.PremiumPacksPresent() {
		floor = 1
	}
	if blocks < floor {
		t.Fatalf("checked %d BLOCKs, fewer than %d; the walk must reach the corpus", blocks, floor)
	}
	t.Logf("%d tool-call BLOCKs checked", blocks)
}
