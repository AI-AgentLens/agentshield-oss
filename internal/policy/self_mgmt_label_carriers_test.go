package policy

import (
	"slices"
	"testing"
)

// TestSelfMgmtLabel_NoAllowRuleCarriesIt is why ADR-057 (#5628) can only
// raise a decision. The change makes is_self_mgmt hold on fewer statements.
// A rule that restricts then loses an excuse and fires more often. An ALLOW
// rule that carried the label would lose an exclusion and allow more often,
// and a tighter label would become a way to lower a decision.
//
// Runs on whatever packs the tree has, so it also covers the open-source tree.
func TestSelfMgmtLabel_NoAllowRuleCarriesIt(t *testing.T) {
	const label = "is_self_mgmt"
	carriers := 0
	for _, r := range loadAllRules(t) {
		if !slices.Contains(r.Match.CommandIntentExclude, label) && !slices.Contains(r.Match.CommandIntentDowngrade, label) {
			continue
		}
		carriers++
		if r.Decision == DecisionAllow {
			t.Errorf("ALLOW rule %s carries %s: tightening the label would make it allow more. "+
				"Narrow the rule another way, or revisit ADR-057 first", r.ID, label)
		}
	}
	if carriers < 100 {
		t.Fatalf("vacuous: %d rules carry %s, want at least 100", carriers, label)
	}
}
