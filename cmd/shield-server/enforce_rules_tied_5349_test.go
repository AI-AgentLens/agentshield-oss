package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5349 at the agentless surface: shield-server reads an mcp__<server>__<tool>
// name and its bare name (mcp.PreferBlockingBareResult), as the hook does.
// When both readings BLOCK, the wire reading's record is kept; a listed rule
// that fired only in the bare reading kept the BLOCK in audit-only mode but
// was missing from the record's rules. It now leads the kept record, with its
// reason and node. Test-local rules: one that names no tool, so it fires on
// the wire name, and the listed one, written against the bare name.

const (
	srv5349Tool     = "zz5349_read"
	srv5349AnyTool  = "zz5349-any-tool"
	srv5349Bare     = "zz5349-bare-read"
	srv5349BareNode = "zz5349/test/bare-read"
)

func srvWith5349(t *testing.T, enforce []string, mode string) *httptest.Server {
	t.Helper()
	testhome.Set(t, t.TempDir())
	dir := t.TempDir()
	shell := map[string]interface{}{"version": "0.1"}
	if enforce != nil {
		shell["enforce_rules"] = enforce
	}
	out, err := yaml.Marshal(shell)
	if err != nil {
		t.Fatal(err)
	}
	shellPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(shellPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	mcpPolicy := `defaults:
  decision: "AUDIT"
rules:
  - id: zz5349-any-tool
    taxonomy: "zz5349/test/any-tool"
    match:
      argument_patterns:
        target: "held-*"
    decision: BLOCK
    reason: "zz5349: a held target, any tool"
  - id: zz5349-bare-read
    taxonomy: "zz5349/test/bare-read"
    match:
      tool_name: zz5349_read
      argument_patterns:
        target: "held-*"
    decision: BLOCK
    reason: "zz5349: a held target read"
`
	mcpPath := filepath.Join(dir, "mcp-policy.yaml")
	if err := os.WriteFile(mcpPath, []byte(mcpPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Options{Version: "test", PolicyPath: shellPath, MCPPolicyPath: mcpPath, LogPath: filepath.Join(dir, "audit.jsonl"), Mode: mode})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestEvaluateEnforceRules_BareReadingRuleOnRecord_5349(t *testing.T) {
	req := evaluateRequest{ToolName: "mcp__zz__" + srv5349Tool, Arguments: map[string]interface{}{"target": "held-1"}}
	enf, _ := srvEval(t, srvWith5349(t, nil, "enforce"), req)
	if enf.Decision != "BLOCK" || !slices.Equal(enf.Rules, []string{srv5349AnyTool}) {
		t.Fatalf("setup, enforce: %+v; want BLOCK on the wire reading's record [%s]", enf, srv5349AnyTool)
	}
	v, _ := srvEval(t, srvWith5349(t, []string{srv5349Bare}, "audit-only"), req)
	want := []string{srv5349Bare, srv5349AnyTool, policy.EnforceRulesRuleID}
	if v.Decision != "BLOCK" || v.Original != "" || !slices.Equal(v.Rules, want) {
		t.Fatalf("audit-only, %s listed: %+v; want BLOCK %v", srv5349Bare, v, want)
	}
	if len(v.Reasons) != 3 || v.Reasons[0] != "zz5349: a held target read" || v.Reasons[2] != policy.EnforceRulesKeptReason([]string{srv5349Bare}) {
		t.Errorf("kept reasons %q; want the listed rule's own first and the enforce-list line last", v.Reasons)
	}
	if len(v.Taxonomy) == 0 || v.Taxonomy[0] != srv5349BareNode {
		t.Errorf("kept taxonomy %v; want %s first", v.Taxonomy, srv5349BareNode)
	}
	// Control: the wire reading's rule listed keeps enforce mode's record.
	own, _ := srvEval(t, srvWith5349(t, []string{srv5349AnyTool}, "audit-only"), req)
	if own.Decision != "BLOCK" || !slices.Equal(own.Rules, []string{srv5349AnyTool, policy.EnforceRulesRuleID}) {
		t.Errorf("audit-only, %s listed: %+v; want BLOCK [%s %s]", srv5349AnyTool, own, srv5349AnyTool, policy.EnforceRulesRuleID)
	}
}
