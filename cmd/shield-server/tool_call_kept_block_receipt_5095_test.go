package main

import (
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// /v1/evaluate's receipt for a tool-call BLOCK audit-only mode keeps for
// self-protection (#5095), the hook's tool path and mcp-eval share the code
// (ApplyModeKeepingSelfProtection). The default MCP policy blocks
// execute_command; a command that names AgentShield's policy and is not a
// plain read is kept. On main the response and the audit record named
// blocked-tool:execute_command alone, the record audit-only lowers for
// `ls -la`. Now both lead with enterprise-self-protect and the keep's
// reason, the rest is enforce mode's, and the remediation names the rule
// after the lead.
func TestEvaluateToolCallKeptBlockLeadsWithSelfProtect_5095(t *testing.T) {
	enforce, _ := newModeServer(t, "enforce", "")
	auditOnly, auditLog := newModeServer(t, "audit-only", "")
	sp := policy.SelfProtectRuleID
	lead := policy.SelfProtectKeptReasonPrefix + "the command names ~/." + "agent" + "shield (AgentShield's own configuration) and is not a plain read"
	for _, tc := range []struct {
		name    string
		command string
		kept    bool
	}{
		{"appends to AgentShield's policy", "echo x >" + "> " + selfProtectionTarget(), true},
		{"reads AgentShield's policy, then something else", "cat " + selfProtectionTarget() + "; zq", true},
		{"control: reads AgentShield's policy through a pipe (#4396)", "cat " + selfProtectionTarget() + " | wc -l", false},
		{"control: ls -la", "ls -la", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := evaluateRequest{ToolName: "execute_command", Arguments: map[string]interface{}{"command": tc.command}}
			_, enf := postEval(t, enforce, req)
			if enf.Decision != "BLOCK" || !reflect.DeepEqual(enf.Rules, []string{"blocked-tool:execute_command"}) {
				t.Fatalf("enforce: %q %v; want BLOCK [blocked-tool:execute_command] (main's record)", enf.Decision, enf.Rules)
			}
			_, aud := postEval(t, auditOnly, req)
			ev := lastAuditRecord(t, auditLog)
			if !tc.kept {
				if aud.Decision != "AUDIT" || aud.OriginalDecision != "BLOCK" || !reflect.DeepEqual(aud.Rules, enf.Rules) {
					t.Errorf("control: %q[was %q] %v; want AUDIT[was BLOCK] with enforce mode's rules", aud.Decision, aud.OriginalDecision, aud.Rules)
				}
				return
			}
			if aud.Decision != "BLOCK" || aud.OriginalDecision != "" {
				t.Fatalf("audit-only: %q[was %q]; want BLOCK, kept (the decision main makes)", aud.Decision, aud.OriginalDecision)
			}
			if len(aud.Rules) != 2 || aud.Rules[0] != sp || len(aud.Reasons) != 2 || !strings.HasPrefix(aud.Reasons[0], policy.SelfProtectKeptReasonPrefix) {
				t.Fatalf("audit-only %v %q; want enforce mode's record led by %s and the keep's reason", aud.Rules, aud.Reasons, sp)
			}
			if runtime.GOOS != "windows" && aud.Reasons[0] != lead {
				t.Errorf("lead %q; want %q", aud.Reasons[0], lead)
			}
			if !reflect.DeepEqual(aud.Rules[1:], enf.Rules) || !reflect.DeepEqual(aud.Reasons[1:], enf.Reasons) || !reflect.DeepEqual(aud.Taxonomy, enf.Taxonomy) {
				t.Errorf("after the lead %v %q %v; want enforce mode's %v %q %v", aud.Rules[1:], aud.Reasons[1:], aud.Taxonomy, enf.Rules, enf.Reasons, enf.Taxonomy)
			}
			if !strings.Contains(aud.Remediation, "blocked-tool:execute_command") || strings.Contains(aud.Remediation, sp) {
				t.Errorf("remediation %q; want it to name blocked-tool:execute_command, not %s", aud.Remediation, sp)
			}
			if got := stringsOfAny(ev["triggered_rules"]); !reflect.DeepEqual(got, aud.Rules) {
				t.Errorf("audit record rules %v; want the response's %v", got, aud.Rules)
			}
		})
	}
}

func stringsOfAny(v interface{}) []string {
	raw, _ := v.([]interface{})
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		s, _ := r.(string)
		out = append(out, s)
	}
	return out
}
