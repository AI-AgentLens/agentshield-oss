package mcp

import (
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// The MCP proxies' record of a BLOCK audit-only mode keeps for
// self-protection (#5095; the proxies were measured with the same defect as
// the other surfaces). The guard keeps its own record (config-file-guard
// leads), and so does a BLOCK a self-protection rule decided. A BLOCK kept
// only by the keep's reading of the arguments (KeepsSelfProtectionBlock: any
// spelling, a relative path by its tail) named
// only the rule that fired, the record audit-only lowers everywhere else. It
// now leads with enterprise-self-protect and what the reading read; the
// rules, reasons and taxonomy after it are enforce mode's. Decisions are
// unchanged. Paths are assembled: this repo dogfoods AgentShield.
func TestHandleToolCall_ProxyKeptBlockLeads_5095(t *testing.T) {
	newTargetHome(t)
	t.Chdir(t.TempDir()) // not HOME, so the guard does not read a relative path
	const tax = "destructive-ops/zq-test/zq-node-5095"
	pol := &MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{
			{ID: "zq-block-agentshield-tool", Match: MCPMatch{ToolNameAny: []string{"zq_sp_read_file"}}, Decision: policy.DecisionBlock, Reason: "sp"},
			{ID: "zq-plain-block", Taxonomy: tax, Match: MCPMatch{ToolNameAny: []string{"write_file", "read_file", "execute_command", "zq_sp_read_file", "zq_note"}}, Decision: policy.DecisionBlock, Reason: "plain"},
		},
	}
	asPolicy := "~/" + spDir + "/policy.yaml"
	lead := func(s string) string { return policy.SelfProtectKeptReasonPrefix + s }
	for _, tc := range []struct {
		name string
		tool string
		args map[string]interface{}
		kept bool
		// rules is the audit-only record's rules; nil means enforce mode's.
		rules []string
		why   string // the lead, when rules has one
	}{
		{"relative hook file write: the guard does not read it, the keep does", "write_file", map[string]interface{}{"path": ".claude/" + "settings.json"}, true,
			[]string{policy.SelfProtectRuleID, "zq-plain-block"}, lead(`the "path" argument names ~/.claude/settings.json (an agent's hook file)`)},
		// #4396: a tool that is not on the list of read tools is kept.
		{"an unlisted tool names AgentShield's policy", "zq_note", map[string]interface{}{"path": spDir + "/policy.yaml"}, true,
			[]string{policy.SelfProtectRuleID, "zq-plain-block"}, lead(`the "path" argument names ~/` + spDir + " (AgentShield's own configuration)")},
		// #5196: the proxy keep reads every leaf of an argument, in sorted
		// order, and the arguments by name. A write whose target is the
		// second element of an array (the guard does not read a relative
		// path; the keep reads its tail): reading only the first leaf would
		// lower it.
		{"a write whose target is an array's second element", "write_file", map[string]interface{}{"paths": []interface{}{"notes.md", "projects/.claude/" + "settings.json"}}, true,
			[]string{policy.SelfProtectRuleID, "zq-plain-block"}, lead(`the "paths" argument names ~/.claude/settings.json (an agent's hook file)`)},
		{"two targets in one array: the first in sorted order", "write_file", map[string]interface{}{"paths": []interface{}{"projects/.cursor/" + "mcp.json", "projects/.claude/" + "settings.json"}}, true,
			[]string{policy.SelfProtectRuleID, "zq-plain-block"}, lead(`the "paths" argument names ~/.claude/settings.json (an agent's hook file)`)},
		{"two arguments name two targets: the first by name", "write_file", map[string]interface{}{"path": "projects/.cursor/" + "mcp.json", "destination": "projects/.claude/" + "settings.json"}, true,
			[]string{policy.SelfProtectRuleID, "zq-plain-block"}, lead(`the "destination" argument names ~/.claude/settings.json (an agent's hook file)`)},
		{"command text, relative after cd", "execute_command", map[string]interface{}{"command": "cd ~ && cat " + spDir + "/policy.yaml | wc -l"}, true,
			[]string{policy.SelfProtectRuleID, "zq-plain-block"}, lead("the command names ~/" + spDir + " (AgentShield's own configuration) and is not a plain read")},
		// Unchanged records.
		{"the guard blocks: config-file-guard leads, as on main", "write_file", map[string]interface{}{"path": asPolicy}, true,
			[]string{"config-file-guard", "zq-plain-block"}, ""},
		{"a self-protection rule decided: enforce mode's record", "zq_sp_read_file", map[string]interface{}{"path": asPolicy}, true, nil, ""},
		{"control: a read of AgentShield's policy, lowered (#4396)", "read_file", map[string]interface{}{"path": asPolicy}, false, nil, ""},
		{"control: no target, lowered", "write_file", map[string]interface{}{"path": "notes.md"}, false, nil, ""},
		{"control: a plain read in command text, lowered", "execute_command", map[string]interface{}{"command": "cat " + asPolicy}, false, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := func(mode string) (bool, AuditEntry) {
				var entries []AuditEntry
				h := newMessageHandler(NewPolicyEvaluator(pol), func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "t", t.TempDir(), nil, nil)
				h.Mode = mode
				params, _ := json.Marshal(map[string]interface{}{"name": tc.tool, "arguments": tc.args})
				raw, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": json.RawMessage(params)})
				msg, _, err := ParseMessage(raw)
				if err != nil {
					t.Fatal(err)
				}
				blocked, _ := h.HandleToolCall(msg)
				if len(entries) == 0 {
					t.Fatalf("%s: no audit entry", mode)
				}
				return blocked, entries[len(entries)-1]
			}
			eb, enf := record("enforce")
			if !eb || enf.Decision != "BLOCK" || containsRule(enf.TriggeredRules, policy.SelfProtectRuleID) {
				t.Fatalf("enforce: blocked %v, %s %v; want BLOCK on its own rules", eb, enf.Decision, enf.TriggeredRules)
			}
			ab, aud := record("audit-only")
			if ab != tc.kept {
				t.Fatalf("audit-only blocked = %v; want %v (record %+v)", ab, tc.kept, aud)
			}
			for i := 0; i < 20; i++ { // map order must not move the record (#5196)
				if b, again := record("audit-only"); b != ab || !reflect.DeepEqual(again.TriggeredRules, aud.TriggeredRules) || !reflect.DeepEqual(again.Reasons, aud.Reasons) {
					t.Fatalf("audit-only record moved between runs: %v %v %q, then %v %v %q", ab, aud.TriggeredRules, aud.Reasons, b, again.TriggeredRules, again.Reasons)
				}
			}
			if !tc.kept {
				if aud.Decision != "AUDIT" || aud.OriginalDecision != "BLOCK" || !reflect.DeepEqual(aud.TriggeredRules, enf.TriggeredRules) {
					t.Errorf("lowered record %s[was %s] %v; want AUDIT[was BLOCK] with enforce mode's rules %v", aud.Decision, aud.OriginalDecision, aud.TriggeredRules, enf.TriggeredRules)
				}
				return
			}
			want := tc.rules
			if want == nil {
				want = enf.TriggeredRules
			}
			if aud.Decision != "BLOCK" || aud.OriginalDecision != "" || !reflect.DeepEqual(aud.TriggeredRules, want) {
				t.Fatalf("audit-only record %s[was %q] %v; want BLOCK %v", aud.Decision, aud.OriginalDecision, aud.TriggeredRules, want)
			}
			if !reflect.DeepEqual(aud.AllTaxonomyRefs(), enf.AllTaxonomyRefs()) {
				t.Errorf("taxonomy %v; want enforce mode's %v (the lead adds no node)", aud.AllTaxonomyRefs(), enf.AllTaxonomyRefs())
			}
			if tc.why == "" {
				if tc.rules == nil && !reflect.DeepEqual(aud.Reasons, enf.Reasons) {
					t.Errorf("reasons %q; want enforce mode's %q", aud.Reasons, enf.Reasons)
				}
				return
			}
			if len(aud.Reasons) != len(enf.Reasons)+1 || aud.Reasons[0] != tc.why || !reflect.DeepEqual(aud.Reasons[1:], enf.Reasons) {
				t.Errorf("reasons %q; want %q, then enforce mode's %q", aud.Reasons, tc.why, enf.Reasons)
			}
			if strings.Contains(strings.ToLower(tc.why), "chang") {
				t.Errorf("reason %q claims a change; the keep's reading reads reads too", tc.why)
			}
		})
	}
}
