package analyzer

import (
	"slices"
	"testing"
)

func TestCombiner_MostRestrictive_BlockWins(t *testing.T) {
	c := NewCombiner(StrategyMostRestrictive)
	findings := []Finding{
		{AnalyzerName: "regex", RuleID: "r1", Decision: "AUDIT", Confidence: 0.70, Reason: "audit reason"},
		{AnalyzerName: "structural", RuleID: "s1", Decision: "BLOCK", Confidence: 0.95, Reason: "block reason"},
	}
	result := c.Combine(findings, "AUDIT")
	if result.Decision != "BLOCK" {
		t.Errorf("expected BLOCK, got %s", result.Decision)
	}
	if len(result.TriggeredRules) != 1 || result.TriggeredRules[0] != "s1" {
		t.Errorf("expected triggered rule s1, got %v", result.TriggeredRules)
	}
}

func TestCombiner_MostRestrictive_SameSeverityCollectsAll(t *testing.T) {
	c := NewCombiner(StrategyMostRestrictive)
	findings := []Finding{
		{AnalyzerName: "regex", RuleID: "r1", Decision: "BLOCK", Confidence: 0.70, Reason: "regex block"},
		{AnalyzerName: "structural", RuleID: "s1", Decision: "BLOCK", Confidence: 0.95, Reason: "structural block"},
	}
	result := c.Combine(findings, "AUDIT")
	if result.Decision != "BLOCK" {
		t.Errorf("expected BLOCK, got %s", result.Decision)
	}
	if len(result.TriggeredRules) != 2 {
		t.Errorf("expected 2 triggered rules, got %d", len(result.TriggeredRules))
	}
}

func TestCombiner_MostRestrictive_NoFindings(t *testing.T) {
	c := NewCombiner(StrategyMostRestrictive)
	result := c.Combine(nil, "AUDIT")
	if result.Decision != "AUDIT" {
		t.Errorf("expected default AUDIT, got %s", result.Decision)
	}
}

func TestCombiner_StructuralAllowOverride(t *testing.T) {
	c := NewCombiner(StrategyMostRestrictive)
	findings := []Finding{
		{
			AnalyzerName: "regex",
			RuleID:       "regex-block-dd",
			Decision:     "BLOCK",
			Confidence:   0.70,
			Reason:       "regex blocks dd",
			TaxonomyRef:  "destructive-ops/disk-ops/disk-overwrite",
		},
		{
			AnalyzerName: "structural",
			RuleID:       "st-allow-dd-to-file",
			Decision:     "ALLOW",
			Confidence:   0.90,
			Reason:       "dd to regular file, not block device",
			TaxonomyRef:  "destructive-ops/disk-ops/disk-overwrite",
			Tags:         []string{"structural-override"},
		},
	}
	result := c.Combine(findings, "AUDIT")
	if result.Decision != "ALLOW" {
		t.Errorf("expected ALLOW (structural override), got %s", result.Decision)
	}
}

// REQUIRE_APPROVAL sits between AUDIT and BLOCK, as decisionSeverity in
// internal/policy ranks it. It ranked below ALLOW here, so any AUDIT or ALLOW
// finding replaced an approval rule (#5571).
func TestCombiner_RequireApprovalRank_5571(t *testing.T) {
	c := NewCombiner(StrategyMostRestrictive)
	appr := Finding{AnalyzerName: "regex", RuleID: "appr", Decision: "REQUIRE_APPROVAL", Confidence: 0.70, Reason: "ask first", TaxonomyRef: "data-exfiltration/ai-data-flows/insecure-transport"}
	other := func(decision string) Finding {
		return Finding{AnalyzerName: "structural", RuleID: "other", Decision: decision, Confidence: 0.90, Reason: "other reason", TaxonomyRef: "data-exfiltration/ai-data-flows/pii-disclosure"}
	}
	rows := []struct {
		name     string
		other    Finding
		decision string
		rules    []string
		nodes    []string
	}{
		{"allow", other("ALLOW"), "REQUIRE_APPROVAL", []string{"appr"}, []string{"data-exfiltration/ai-data-flows/insecure-transport"}},
		{"audit", other("AUDIT"), "REQUIRE_APPROVAL", []string{"appr", "other"}, []string{"data-exfiltration/ai-data-flows/insecure-transport", "data-exfiltration/ai-data-flows/pii-disclosure"}},
		{"block", other("BLOCK"), "BLOCK", []string{"other"}, []string{"data-exfiltration/ai-data-flows/pii-disclosure"}},
		{"unknown", other("SANDBOX"), "REQUIRE_APPROVAL", []string{"appr"}, []string{"data-exfiltration/ai-data-flows/insecure-transport"}},
	}
	for _, r := range rows {
		for order, findings := range map[string][]Finding{"approval first": {appr, r.other}, "approval last": {r.other, appr}} {
			got := c.Combine(findings, "ALLOW")
			if got.Decision != r.decision || !slices.Equal(got.TriggeredRules, r.rules) || !slices.Equal(got.TaxonomyRefs, r.nodes) {
				t.Errorf("%s, %s: %s %v %v, want %s %v %v", r.name, order, got.Decision, got.TriggeredRules, got.TaxonomyRefs, r.decision, r.rules, r.nodes)
			}
			if len(got.Reasons) != len(got.TriggeredRules) {
				t.Errorf("%s, %s: %d reasons for %d rules", r.name, order, len(got.Reasons), len(got.TriggeredRules))
			}
		}
	}

	// An AUDIT that a structural ALLOW override took out is not named either.
	override := Finding{AnalyzerName: "structural", RuleID: "ov", Decision: "ALLOW", Confidence: 0.90, TaxonomyRef: "destructive-ops/disk-ops/disk-overwrite", Tags: []string{"structural-override"}}
	excused := Finding{AnalyzerName: "regex", RuleID: "excused", Decision: "AUDIT", Confidence: 0.70, Reason: "r", TaxonomyRef: "destructive-ops/disk-ops/disk-overwrite"}
	if got := c.Combine([]Finding{override, excused, appr}, "ALLOW"); !slices.Equal(got.TriggeredRules, []string{"appr"}) {
		t.Errorf("overridden AUDIT: rules %v, want only appr", got.TriggeredRules)
	}
}
