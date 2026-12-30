package policy

import (
	"slices"
	"testing"
)

// #5571: an approval rule and an AUDIT rule of a parsed kind match one command.
// The approval rule decides, and the record also names the AUDIT rule and its
// node (ADR-025).
func TestApprovalOutranksParsedAudit_5571(t *testing.T) {
	rules := func(program string) *Policy {
		return &Policy{
			Version:  "0.1",
			Defaults: Defaults{Decision: DecisionAllow},
			Rules: []Rule{
				{ID: "zz-appr", Taxonomy: "data-exfiltration/ai-data-flows/insecure-transport", Match: Match{CommandRegex: "^" + program + " aa"}, Decision: DecisionRequireApproval, Reason: "ask"},
				{ID: "zz-aud", Taxonomy: "data-exfiltration/ai-data-flows/pii-disclosure", Match: Match{Structural: &StructuralMatch{Executable: StringOrList{"zool"}}}, Decision: DecisionAudit, Reason: "record"},
				{ID: "zz-allow", Match: Match{CommandPrefix: []string{program}}, Decision: DecisionAllow, Reason: "fine"},
			},
		}
	}
	rows := []struct {
		program, command string
		decision         Decision
		has              []string
		lacks            []string
	}{
		{"zool", "zool aa", DecisionRequireApproval, []string{"zz-appr", "zz-aud"}, []string{"zz-allow"}},
		{"zool", "zool bb", DecisionAudit, []string{"zz-aud"}, []string{"zz-appr"}},
		{"yool", "yool aa", DecisionRequireApproval, []string{"zz-appr"}, []string{"zz-aud", "zz-allow"}},
	}
	for _, r := range rows {
		eng, err := NewEngineWithAnalyzers(rules(r.program), 0)
		if err != nil {
			t.Fatal(err)
		}
		got := eng.Evaluate(r.command, nil)
		if got.Decision != r.decision {
			t.Errorf("%s: %s %v, want %s", r.command, got.Decision, got.TriggeredRules, r.decision)
		}
		for _, id := range r.has {
			if !slices.Contains(got.TriggeredRules, id) {
				t.Errorf("%s: %v does not name %s", r.command, got.TriggeredRules, id)
			}
		}
		for _, id := range r.lacks {
			if slices.Contains(got.TriggeredRules, id) {
				t.Errorf("%s: %v names %s", r.command, got.TriggeredRules, id)
			}
		}
	}
	// The record maps to both nodes.
	eng, _ := NewEngineWithAnalyzers(rules("zool"), 0)
	if got := eng.Evaluate("zool aa", nil).TaxonomyRefs; !slices.Equal(got, []string{"data-exfiltration/ai-data-flows/insecure-transport", "data-exfiltration/ai-data-flows/pii-disclosure"}) {
		t.Errorf("nodes %v, want both rules' nodes", got)
	}
}
