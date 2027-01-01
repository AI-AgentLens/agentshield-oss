package mcp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// The record of a tool-call BLOCK audit-only mode keeps for self-protection,
// on the surfaces that share ApplyModeKeepingSelfProtection: shield-server
// /v1/evaluate, mcp-eval and the hook's tool path (#5095, #5089 on the tool
// path). When the keep held because the call changes a self-protection
// target, the BLOCK's own rules are ordinary ones audit-only lowers
// everywhere else, so the record leads with enterprise-self-protect and the
// keep's reason; the rules, reasons and taxonomy that fired follow,
// unchanged. A BLOCK a self-protection rule decided keeps enforce mode's
// record exactly. Decisions are TestApplyModeKeepingSelfProtection's,
// unchanged. Paths are assembled: this repo dogfoods AgentShield.

const keptRecordTax = "destructive-ops/zq-test/zq-node-5095"

func keptRecordEvaluator() *PolicyEvaluator {
	return NewPolicyEvaluator(&MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{
			{ID: "zq-block-agentshield-tool", Match: MCPMatch{ToolNameAny: []string{"zq_sp_write_file"}}, Decision: policy.DecisionBlock, Reason: "sp"},
			{ID: "zq-plain-block", Taxonomy: keptRecordTax, Match: MCPMatch{ToolNameAny: []string{"zq_write_file", "zq_edit_file", "zq_copy_file", "zq_read_file", "zq_run_command", "zq_sp_write_file"}}, Decision: policy.DecisionBlock, Reason: "plain"},
			// A customer rule that reuses the lead's id: compared like any
			// other rule, and its record is not led again.
			{ID: policy.SelfProtectRuleID, Match: MCPMatch{ToolNameAny: []string{"zq_save_file"}}, Decision: policy.DecisionBlock, Reason: "customer rule under the lead's id"},
		},
	})
}

func TestApplyModeKeepingSelfProtection_KeptRecordLeads_5095(t *testing.T) {
	setTestHome(t, t.TempDir())
	e := keptRecordEvaluator()
	as := "." + "agent" + "shield"
	lead := func(s string) string { return policy.SelfProtectKeptReasonPrefix + s }
	pathLead := func(arg, rel, class, tool, shape string) string {
		return lead(`the "` + arg + `" argument names ~/` + rel + " (" + class + `), and the tool's name, "` + tool + `", is ` + shape)
	}
	const mutating, exec = "write-, move- or delete-shaped", "exec-shaped"
	cases := []struct {
		name string
		tool string
		args map[string]interface{}
		// why is the lead; "" means the record is enforce mode's exactly.
		why string
	}{
		{"a self-protection rule decided: enforce mode's record", "zq_sp_write_file", pathArg(asPolicy), ""},
		{"write to AgentShield's config", "zq_write_file", pathArg(asPolicy),
			pathLead("path", as, "AgentShield's own configuration", "zq_write_file", mutating)},
		{"edit of an agent hook file", "zq_edit_file", pathArg(hookFile),
			pathLead("path", ".claude/settings.json", "an agent's hook file", "zq_edit_file", mutating)},
		{"write to an agent MCP config file", "zq_write_file", pathArg(mcpConfig),
			pathLead("path", ".cursor/mcp.json", "an agent's MCP configuration", "zq_write_file", mutating)},
		{"a copy whose source is the target is named, not called a change", "zq_copy_file", map[string]interface{}{"source": asPolicy, "destination": "/tmp/zq"},
			pathLead("source", as, "AgentShield's own configuration", "zq_copy_file", mutating)},
		{"mcp__ wire name", "mcp__srv__zq_write_file", pathArg(asPolicy),
			pathLead("path", as, "AgentShield's own configuration", "mcp__srv__zq_write_file", mutating)},
		{"exec tool, command text that is not a plain read", "zq_run_command", map[string]interface{}{"command": "echo x >" + "> " + asPolicy},
			lead("the command names ~/" + as + " (AgentShield's own configuration) and is not a plain read")},
		{"exec tool, a path argument beside a plain read", "zq_run_command", map[string]interface{}{"command": "ls", "directory": home(as)},
			pathLead("directory", as, "AgentShield's own configuration", "zq_run_command", exec)},
		// Two arguments name two targets: the reason names the first by
		// argument name, the same on every run.
		{"two targets: the first argument by name", "zq_copy_file", map[string]interface{}{"source": hookFile, "destination": asPolicy},
			pathLead("destination", as, "AgentShield's own configuration", "zq_copy_file", mutating)},
		{"a record that already names the lead's id is not led again", "zq_save_file", pathArg(asPolicy), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e.EvaluateToolCall(tc.tool, tc.args)
			if b, ok := BareToolName(tc.tool); ok {
				r = PreferBlockingBareResult(r, e.EvaluateToolCall(b, tc.args))
			}
			if r.Decision != policy.DecisionBlock || len(r.TriggeredRules) == 0 || r.TriggeredRules[0] == policy.SelfProtectRuleID && tc.tool != "zq_save_file" {
				t.Fatalf("setup: enforce verdict %s %v; want BLOCK on its own rules", r.Decision, r.TriggeredRules)
			}
			if got := e.ApplyModeKeepingSelfProtection(r, "enforce", tc.tool, tc.args); !reflect.DeepEqual(got, r) {
				t.Errorf("enforce mode changed the record: %+v", got)
			}
			for i := 0; i < 20; i++ { // map order must not move the reason
				got := e.ApplyModeKeepingSelfProtection(r, "audit-only", tc.tool, tc.args)
				want := r
				if tc.why != "" {
					want.TriggeredRules = append([]string{policy.SelfProtectRuleID}, r.TriggeredRules...)
					want.Reasons = append([]string{tc.why}, r.Reasons...)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("audit-only record\n  %+v\nwant\n  %+v", got, want)
				}
				if got.Decision != policy.DecisionBlock || got.OriginalDecision != "" {
					t.Fatalf("audit-only decision %s (original %q); want BLOCK, kept", got.Decision, got.OriginalDecision)
				}
				if !reflect.DeepEqual(got.AllTaxonomyRefs(), r.AllTaxonomyRefs()) {
					t.Fatalf("taxonomy %v; want enforce mode's %v (the lead adds no node)", got.AllTaxonomyRefs(), r.AllTaxonomyRefs())
				}
			}
			if strings.Contains(strings.ToLower(tc.why), "chang") {
				t.Errorf("reason %q claims a change; the keep's reading names, it does not tell a read from a write", tc.why)
			}
		})
	}

	// Lowered BLOCKs and every non-BLOCK keep ApplyMode's record: no lead.
	for _, tc := range []struct {
		name string
		tool string
		args map[string]interface{}
	}{
		{"control: read of AgentShield's config", "zq_read_file", pathArg(asPolicy)},
		{"control: write elsewhere", "zq_write_file", pathArg(otherPath)},
		{"control: exec tool, a plain read of the target", "zq_run_command", map[string]interface{}{"command": "cat " + asPolicy}},
		{"control: exec tool, the target piped into a reader (#4396)", "zq_run_command", map[string]interface{}{"command": "cat " + asPolicy + " | head"}},
		{"no-op control: AUDIT on the target", "zq_reader", pathArg(asPolicy)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := e.EvaluateToolCall(tc.tool, tc.args)
			got := e.ApplyModeKeepingSelfProtection(r, "audit-only", tc.tool, tc.args)
			if want := ApplyMode(r, "audit-only"); !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, want ApplyMode's %+v", got, want)
			}
		})
	}
}

// keptForFindingsReason reads the target back from a finding's Pattern. Every
// self-protection target's finding must parse, so a change to that spelling
// cannot silently drop the target from the reason.
func TestKeptForFindingsReason_EveryTargetParses_5095(t *testing.T) {
	setTestHome(t, t.TempDir())
	targets := selfProtectTargets()
	if len(targets) < 3 {
		t.Fatalf("%d self-protection targets; want at least 3", len(targets))
	}
	for _, tg := range targets {
		findings := selfProtectFindings("zq_write_file", pathArg(home(tg.rel)))
		if len(findings) == 0 {
			t.Errorf("~/%s: no finding for a write", tg.rel)
			continue
		}
		// The target the guard names: a file under a protected directory
		// reads as the directory (~/.agentshield/policy.yaml as ~/.agentshield).
		want, ok := namesTargetGuard(home(tg.rel))
		if !ok {
			t.Fatalf("~/%s: the guard does not name it", tg.rel)
		}
		if rel, ok := findingTarget(findings[0]); !ok || rel != want {
			t.Errorf("~/%s: finding pattern %q reads back as %q, %v; want %q", tg.rel, findings[0].Pattern, rel, ok, want)
		}
		if why := keptForFindingsReason("zq_write_file", findings); !strings.Contains(why, "~/"+want+" ("+targetClass(want)+")") {
			t.Errorf("~/%s: reason %q does not name the target ~/%s", tg.rel, why, want)
		}
	}
	// A pattern in another spelling falls back to the class-free wording.
	why := keptForFindingsReason("zq_write_file", []ConfigGuardFinding{{ArgName: "path", Pattern: "zq"}})
	if want := policy.SelfProtectKeptReasonPrefix + `the "path" argument names AgentShield's configuration or an agent's hook or MCP configuration file, and the tool's name, "zq_write_file", is write-, move- or delete-shaped`; why != want {
		t.Errorf("fallback reason %q; want %q", why, want)
	}
}
