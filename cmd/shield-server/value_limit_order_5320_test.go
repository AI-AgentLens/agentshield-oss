package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// #5320 at the agentless surface: a value-limit BLOCK over an AUDIT rule
// leads with the cap, in the response and in the server's audit record. The
// SaaS credits an event to its first rule and reads its first node; before,
// they were the AUDIT rule's. Test-local rules and invented tool names, so no
// embedded rule matches and this runs in the open-source tree.

const orderPolicyYAML = `defaults:
  decision: "AUDIT"
rules:
  - id: zz5320-audit-remit
    taxonomy: "zz5320/test/remittance-tool-used"
    match:
      tool_name_any: ["zz5320_remit"]
    decision: "AUDIT"
    reason: "zz5320: a remittance tool was used"
value_limits:
  - id: zz5320-cap-remit-amount
    taxonomy: "zz5320/test/unbounded-remittance"
    tool_name_regex: "zz5320_remit"
    argument: "amount"
    max: 100
    decision: "BLOCK"
    reason: "zz5320: remittance over the cap"
`

func TestEvaluateValueLimitBlockLeadsWithTheCap_5320(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp-policy.yaml")
	if err := os.WriteFile(path, []byte(orderPolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	ts, logPath := newModeServer(t, "enforce", path)
	for _, tool := range []string{"zz5320_remit", "mcp__zzsrv__zz5320_remit"} {
		_, v := postEval(t, ts, evaluateRequest{ToolName: tool, Arguments: map[string]interface{}{"amount": 5000}})
		want := []string{"value-limit", "zz5320-cap-remit-amount", "zz5320-audit-remit"}
		if v.Decision != "BLOCK" || !slices.Equal(v.Rules, want) ||
			!slices.Equal(v.Taxonomy, []string{"zz5320/test/unbounded-remittance", "zz5320/test/remittance-tool-used"}) ||
			len(v.Reasons) != 2 || !strings.Contains(v.Reasons[0], "remittance over the cap") {
			t.Errorf("%s: %s %v %q %v; want BLOCK %v with the cap's reason and node first", tool, v.Decision, v.Rules, v.Reasons, v.Taxonomy, want)
		}
		if ev := lastAuditRecord(t, logPath); !slices.Equal(erStringsSrv(ev["triggered_rules"]), want) {
			t.Errorf("%s: audit record rules %v; want %v", tool, ev["triggered_rules"], want)
		}
	}
	// No-op control: under the cap the record is the AUDIT rule's alone.
	if _, v := postEval(t, ts, evaluateRequest{ToolName: "zz5320_remit", Arguments: map[string]interface{}{"amount": 5}}); v.Decision != "AUDIT" || !slices.Equal(v.Rules, []string{"zz5320-audit-remit"}) {
		t.Errorf("under the cap: %s %v; want AUDIT by the rule alone", v.Decision, v.Rules)
	}
}

func erStringsSrv(v interface{}) []string {
	xs, _ := v.([]interface{})
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
