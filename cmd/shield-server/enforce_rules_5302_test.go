package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5302 at the agentless surface: in audit-only mode (--mode audit-only) the
// shell policy's enforce_rules keep a BLOCK a listed rule decided, on the
// shell pipeline, the PowerShell lane and the tool-call path; an unlisted
// rule's BLOCK is AUDIT with original_decision BLOCK, as before. The MCP
// rules are #5001's test-local ones (srvMCPPolicy); the PowerShell row's
// rule is the community ps-block-remove-drive-root.

func srvWith5302(t *testing.T, enforce []string) *httptest.Server {
	t.Helper()
	return srvWith5302Mode(t, enforce, "audit-only")
}

func srvWith5302Mode(t *testing.T, enforce []string, mode string) *httptest.Server {
	t.Helper()
	testhome.Set(t, t.TempDir())
	dir := t.TempDir()
	pol := map[string]interface{}{
		"version": "0.1",
		"rules": []map[string]interface{}{
			{"id": srvShellRule, "taxonomy": "zz5302/test/shell-target", "match": map[string]interface{}{"command_regex": `^zz5001-shell\b`}, "decision": "BLOCK", "reason": "zz5001: the shell twin"},
			{"id": "zz5302-shell-other", "match": map[string]interface{}{"command_regex": `^zz5302-other\b`}, "decision": "BLOCK", "reason": "zz5302: unlisted"},
		},
	}
	if enforce != nil {
		pol["enforce_rules"] = enforce
	}
	out, err := yaml.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	shell := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(shell, out, 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Options{Version: "test", PolicyPath: shell, MCPPolicyPath: srvMCPPolicy(t), LogPath: filepath.Join(dir, "audit.jsonl"), Mode: mode})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestEvaluateEnforceRules5302(t *testing.T) {
	psReq := withRoute(evaluateRequest{Command: `Remove-Item -Recurse -Force C:\`, Cwd: `C:\repo`}, "claude-code", "PowerShell", "windows")
	for _, c := range []struct {
		name   string
		req    evaluateRequest
		listed string
		first  string // the kept record's first rule: the listed rule, or the value-limit label enforce mode puts before it
	}{
		{"shell", evaluateRequest{Command: srvShellCmd}, srvShellRule, srvShellRule},
		{"PowerShell lane", psReq, "ps-block-remove-drive-root", "ps-block-remove-drive-root"},
		{"tool call", probeReq(), srvBlock, srvBlock},
		{"tool call, value limit", meterReq(), srvCap, "value-limit"},
		{"tool call, mcp__ name (bare reading)", evaluateRequest{ToolName: "mcp__zz__" + srvTool, Arguments: probeReq().Arguments}, srvBlock, srvBlock},
	} {
		t.Run(c.name, func(t *testing.T) {
			if v, _ := srvEval(t, srvWith5302(t, nil), c.req); v.Decision != "AUDIT" || v.Original != "BLOCK" {
				t.Fatalf("setup, no list: %+v; want AUDIT with original BLOCK", v)
			}
			v, resp := srvEval(t, srvWith5302(t, []string{c.listed}), c.req)
			n, m := len(v.Rules), len(v.Reasons)
			if v.Decision != "BLOCK" || v.Original != "" || n < 2 || v.Rules[0] != c.first || v.Rules[n-1] != policy.EnforceRulesRuleID ||
				!contains(v.Rules, c.listed) || m < 2 || v.Reasons[m-1] != policy.EnforceRulesKeptReason([]string{c.listed}) {
				t.Errorf("%s listed: %+v; want BLOCK with %s first and %s after the rules", c.listed, v, c.first, policy.EnforceRulesRuleID)
			}
			// The receipt is enforce mode's: the same rules (the marker
			// aside) and the same taxonomy.
			enf, _ := srvEval(t, srvWith5302Mode(t, nil, "enforce"), c.req)
			// (#5001's value-limit test rule carries no node; every other row's does.)
			if n > 0 && (strings.Join(v.Rules[:n-1], ",") != strings.Join(enf.Rules, ",") || len(v.Taxonomy) == 0 && c.first != "value-limit" || strings.Join(v.Taxonomy, ",") != strings.Join(enf.Taxonomy, ",")) {
				t.Errorf("%s listed: receipt %v %v; enforce mode's %v %v", c.listed, v.Rules, v.Taxonomy, enf.Rules, enf.Taxonomy)
			}
			// The way out is taking the rule off the list (or, on a host
			// that reads as managed, the organisation's policy), never
			// disabling it.
			if strings.Contains(resp.Remediation, "rule disable") ||
				!strings.Contains(resp.Remediation, "agentshield rule unenforce "+c.listed) && !strings.Contains(resp.Remediation, "organisation's policy enforces rule "+c.listed) {
				t.Errorf("%s listed: remediation %q", c.listed, resp.Remediation)
			}
			if v, _ := srvEval(t, srvWith5302(t, []string{"zz5302-unrelated"}), c.req); v.Decision != "AUDIT" || v.Original != "BLOCK" || contains(v.Rules, policy.EnforceRulesRuleID) {
				t.Errorf("another rule listed: %+v; want AUDIT with original BLOCK", v)
			}
		})
	}
	// Not kept by association: the AUDIT rule recorded on the same call.
	if v, _ := srvEval(t, srvWith5302(t, []string{srvAudit}), probeReq()); v.Decision != "AUDIT" || v.Original != "BLOCK" {
		t.Errorf("%s listed beside %s's BLOCK: %+v; want AUDIT with original BLOCK", srvAudit, srvBlock, v)
	}
}
