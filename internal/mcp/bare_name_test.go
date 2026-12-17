package mcp

import (
	"reflect"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

func TestBareToolName(t *testing.T) {
	for in, want := range map[string]string{
		"mcp__fs__write_file":     "write_file",
		"mcp__my_srv__write_file": "write_file",
		"mcp__a__b__c":            "b__c",
	} {
		if got, ok := BareToolName(in); !ok || got != want {
			t.Errorf("%q: got %q,%v want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"write_file", "mcp__", "mcp__fs", "mcp__fs__", "mcp____x", "Write"} {
		if got, ok := BareToolName(in); ok {
			t.Errorf("%q: got %q, want no bare name", in, got)
		}
	}
}

func TestPreferBlockingBareResult(t *testing.T) {
	audit := MCPEvalResult{Decision: policy.DecisionAudit}
	allow := MCPEvalResult{Decision: policy.DecisionAllow}
	block := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"bare-rule"}, decidedBy: []string{"bare-rule"}}
	wouldBlock := MCPEvalResult{Decision: policy.DecisionAudit, OriginalDecision: policy.DecisionBlock, TriggeredRules: []string{"bare-rule"}}
	wireBlock := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"wire-rule"}, decidedBy: []string{"wire-rule"}}
	wireWouldBlock := MCPEvalResult{Decision: policy.DecisionAudit, OriginalDecision: policy.DecisionBlock, TriggeredRules: []string{"wire-rule"}}
	bareAudit := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"bare-audit"}, TaxonomyRefs: []string{"k/s/n"}}
	wireAudit := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"wire-audit"}}
	approval := MCPEvalResult{Decision: policy.DecisionRequireApproval, TriggeredRules: []string{"wire-rule"}}

	for _, c := range []struct {
		name       string
		wire, bare MCPEvalResult
		want       MCPEvalResult
	}{
		{"enforce: bare block replaces wire audit", audit, block, block},
		{"enforce: bare block replaces wire allow", allow, block, block},
		{"enforce: bare block replaces wire require-approval", approval, block, block},
		{"audit-only: bare would-block is recorded", audit, wouldBlock, wouldBlock},
		{"wire block is kept", wireBlock, block, wireBlock},
		{"wire would-block is kept", wireWouldBlock, wouldBlock, wireWouldBlock},
		{"bare audit never lowers wire require-approval", approval, audit, approval},
		{"bare allow never lowers wire audit", audit, allow, audit},
		{"same AUDIT: bare rule match keeps the receipt (#4379)", audit, bareAudit, bareAudit},
		{"same AUDIT: wire's own rule match is kept", wireAudit, bareAudit, wireAudit},
		{"bare AUDIT rule never replaces wire require-approval", approval, bareAudit, approval},
		{"audit-only: wire would-block is not replaced by bare plain audit", wireWouldBlock, bareAudit, wireWouldBlock},
	} {
		// Which reading is kept, and its record. Which rules decided a
		// BLOCK (decidedBy, #5302) is checked below.
		got := PreferBlockingBareResult(c.wire, c.bare)
		got.decidedBy, got.riderRules, got.riderReasons = nil, 0, 0
		want := c.want
		want.decidedBy = nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, want)
		}
	}
	// #5302: when both readings BLOCK, the wire record is kept and the bare
	// reading's rule still counts as one that decided the BLOCK, for the
	// policy's enforce_rules.
	if got := PreferBlockingBareResult(wireBlock, block).blockDeciders(); !reflect.DeepEqual(got, []string{"wire-rule", "bare-rule"}) {
		t.Errorf("wire and bare BLOCK: deciders %v; want both readings' rules", got)
	}
	if got := PreferBlockingBareResult(audit, block).blockDeciders(); !reflect.DeepEqual(got, []string{"bare-rule"}) {
		t.Errorf("bare BLOCK over wire AUDIT: deciders %v; want the bare rule", got)
	}
}
