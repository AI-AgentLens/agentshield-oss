package mcp

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// A record whose own rules carry no taxonomy relied on the audit sink to fill
// it from those rules (withRuleTaxonomy, #4734). With a composite's node on
// the record the sink no longer fills it, so the record's own rules' nodes are
// resolved first and lead.
func TestCompositeAudit_OwnRulesKeepTheirNodeFirst_5445(t *testing.T) {
	own := MCPRule{ID: "zz5445-own-audit", Match: MCPMatch{ToolNameNotPrefixAny: []string{"__mcp_"}, ArgumentPatterns: map[string]string{"zz5445": "audit-me"}},
		Decision: policy.DecisionAudit, Reason: "zz5445 own audit", Taxonomy: "test-own/zz5445-audit"}
	ev := NewPolicyEvaluator(compositeAuditPolicy(true, own))
	h := &MessageHandler{Evaluator: ev}
	// The call's own result as a Go check records it: the rule id with no
	// taxonomy on the result.
	r := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{own.ID}, Reasons: []string{own.Reason}}
	comp := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"sentinel" + syntheticLethalTrifecta}, Reasons: []string{"composite decided"},
		TaxonomyRefs: []string{compositeSentinelTaxonomy(syntheticLethalTrifecta)}}
	got := h.withCompositeAudits(r, []MCPEvalResult{comp})
	if want := []string{own.Taxonomy, compositeSentinelTaxonomy(syntheticLethalTrifecta)}; !slices.Equal(got.AllTaxonomyRefs(), want) {
		t.Errorf("taxonomy %v; want %v", got.AllTaxonomyRefs(), want)
	}
	if got.Decision != r.Decision || !slices.Equal(got.TriggeredRules, []string{own.ID, comp.TriggeredRules[0]}) {
		t.Errorf("got %s %v", got.Decision, got.TriggeredRules)
	}
	// Nothing to add (the composite's rule is already on the record): r as it is.
	if again := h.withCompositeAudits(got, []MCPEvalResult{comp}); !slices.Equal(again.TriggeredRules, got.TriggeredRules) || !slices.Equal(again.Reasons, got.Reasons) {
		t.Errorf("a second add changed the record: %v", again.TriggeredRules)
	}
}

// compositeFinding keeps a rule only when its tool-name matcher literally
// names the synthetic tool and does not match the real call's tool. Each
// excluded row is a mutant's witness: the accidental regex and the dunder
// regex fail if the literal-name test is dropped (M2), the regex that also
// names the real tool fails if the real-tool exclusion is dropped (M1).
func TestCompositeFinding_LiteralNamesOnly_5445(t *testing.T) {
	syn, real := syntheticApprovalBurst, "write_config"
	rule := func(id string, m MCPMatch) MCPRule {
		return MCPRule{ID: id, Match: m, Decision: policy.DecisionAudit, Reason: id + " reason", Taxonomy: "test/" + id}
	}
	rows := []struct {
		rule MCPRule
		keep bool
	}{
		{rule("exact-name", MCPMatch{ToolName: syn}), true},
		{rule("name-any", MCPMatch{ToolNameAny: []string{"other", syn}}), true},
		{rule("anchored-regex", MCPMatch{ToolNameRegex: "^" + syn + "$"}), true},
		{rule("accidental-regex", MCPMatch{ToolNameRegex: "(?i)approv"}), false},
		{rule("dunder-regex", MCPMatch{ToolNameRegex: "^__.*"}), false},
		{rule("names-real-too", MCPMatch{ToolNameRegex: "^(" + syn + "|" + real + ")$"}), false},
		{rule("no-tool-name", MCPMatch{ArgumentPatterns: map[string]string{"x": "*"}}), false},
	}
	p := &MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}}
	var verdict MCPEvalResult
	verdict.Decision = policy.DecisionAudit
	for _, r := range rows {
		p.Rules = append(p.Rules, r.rule)
		verdict.TriggeredRules = append(verdict.TriggeredRules, r.rule.ID)
		verdict.Reasons = append(verdict.Reasons, r.rule.Reason)
	}
	got := NewPolicyEvaluator(p).compositeFinding(syn, real, verdict)
	for _, r := range rows {
		if hasRule(got.TriggeredRules, r.rule.ID) != r.keep {
			t.Errorf("%s: kept = %v; want %v", r.rule.ID, !r.keep, r.keep)
		}
		if hasRule(got.TaxonomyRefs, r.rule.Taxonomy) != r.keep {
			t.Errorf("%s: node kept = %v; want %v", r.rule.ID, !r.keep, r.keep)
		}
	}
	if len(got.Reasons) != len(got.TriggeredRules) {
		t.Errorf("reasons %q not paired with rules %v", got.Reasons, got.TriggeredRules)
	}
}

// A record that decides BLOCK, or an audit-only record whose original
// decision was BLOCK or REQUIRE_APPROVAL, gains nothing (#5507 review, C1).
func TestWithCompositeAudits_OnlyAuditOrAllowRecords_5445(t *testing.T) {
	h := &MessageHandler{Evaluator: NewPolicyEvaluator(compositeAuditPolicy(true))}
	comp := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"sentinel" + syntheticApprovalBurst}, Reasons: []string{"c"},
		TaxonomyRefs: []string{compositeSentinelTaxonomy(syntheticApprovalBurst)}}
	for _, r := range []struct {
		d, orig policy.Decision
		takes   bool
	}{
		{policy.DecisionAudit, "", true},
		{policy.DecisionAllow, "", true},
		{policy.DecisionBlock, "", false},
		{policy.DecisionRequireApproval, "", false},
		{policy.DecisionAudit, policy.DecisionBlock, false},
		{policy.DecisionAudit, policy.DecisionRequireApproval, false},
	} {
		own := MCPEvalResult{Decision: r.d, OriginalDecision: r.orig, TriggeredRules: []string{"blocked-tool:x"}, Reasons: []string{"own"}}
		got := h.withCompositeAudits(own, []MCPEvalResult{comp})
		if added := len(got.TriggeredRules) > 1; added != r.takes {
			t.Errorf("%s (original %q): composite added = %v; want %v (%v %v)", r.d, r.orig, added, r.takes, got.TriggeredRules, got.AllTaxonomyRefs())
		}
		if !r.takes && (len(got.AllTaxonomyRefs()) != 0 || got.Decision != r.d) {
			t.Errorf("%s (original %q): record changed: %v %v", r.d, r.orig, got.TriggeredRules, got.AllTaxonomyRefs())
		}
	}
}

// Every shipped tool rule that matches a composite's synthetic tool names it
// literally (namesSyntheticTool), so the literal test loses no shipped
// composite rule. Over the community, premium and optional packs.
func TestCompositeRules_NameTheirSyntheticTool_5445(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	synthetics := []string{
		syntheticApprovalBaitSwitch, syntheticApprovalBurst,
		syntheticSubAgentTaskEscalation, syntheticSubAgentScopeWidening,
		syntheticLethalTrifecta, syntheticCompoSkillChain,
		syntheticLateralWriteAfterIngest, syntheticBrowserGameJailbreak,
		syntheticFetchDiversityBurst, syntheticFetchEnumerablePattern,
	}
	ev := mcpEvaluatorFromDirs(t, mcpPacksDir(), premiumMCPPacksDir(), optionalPremiumMCPPacksDir())
	var rules, matching int
	for _, r := range ev.policy.Rules {
		rules++
		for _, s := range synthetics {
			if !ruleNamesTool(r.Match, s) {
				continue
			}
			if !namesSyntheticTool(r.Match, s) {
				// A rule whose matcher reaches every tool is not a composite
				// rule; any other match must spell the synthetic name.
				if !ruleNamesTool(r.Match, "write_config") {
					t.Errorf("rule %s matches %s without naming it", r.ID, s)
				}
				continue
			}
			matching++
		}
	}
	t.Logf("tool rules %d; (rule, synthetic) pairs named literally %d", rules, matching)
	if rules < 500 || matching < len(synthetics) {
		t.Fatalf("vacuous: %d tool rules, %d named pairs; want every composite named", rules, matching)
	}
}
