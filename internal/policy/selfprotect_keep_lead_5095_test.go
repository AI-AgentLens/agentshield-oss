package policy

import (
	"reflect"
	"testing"
)

// LeadKeptRecord is the one definition of a kept BLOCK's lead, shared by the
// shell engine (keptForSelfProtection) and the tool-call surfaces
// (mcp.PolicyEvaluator.ApplyModeKeepingSelfProtection, #5095).
func TestLeadKeptRecord_5095(t *testing.T) {
	rules, reasons := []string{"zq-a", "zq-b"}, []string{"a", "b"}
	for _, tc := range []struct {
		name               string
		rules, reasons     []string
		why                string
		wantRules, wantRsn []string
		wantLed            bool
	}{
		{"led", rules, reasons, "why", []string{SelfProtectRuleID, "zq-a", "zq-b"}, []string{"why", "a", "b"}, true},
		{"a self-protection rule decided: unchanged", rules, reasons, "", rules, reasons, false},
		{"already names the lead's id: unchanged", []string{"zq-a", SelfProtectRuleID}, reasons, "why", []string{"zq-a", SelfProtectRuleID}, reasons, false},
		{"no rules: the lead alone", nil, nil, "why", []string{SelfProtectRuleID}, []string{"why"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inRules, inReasons := append([]string(nil), tc.rules...), append([]string(nil), tc.reasons...)
			gotRules, gotReasons, led := LeadKeptRecord(tc.rules, tc.reasons, tc.why)
			if !reflect.DeepEqual(gotRules, tc.wantRules) || !reflect.DeepEqual(gotReasons, tc.wantRsn) || led != tc.wantLed {
				t.Errorf("LeadKeptRecord = %v %q %v; want %v %q %v", gotRules, gotReasons, led, tc.wantRules, tc.wantRsn, tc.wantLed)
			}
			if !reflect.DeepEqual(tc.rules, inRules) || !reflect.DeepEqual(tc.reasons, inReasons) {
				t.Errorf("the caller's slices changed: %v %q", tc.rules, tc.reasons)
			}
		})
	}
	// The shell's record is the same lead.
	r := keptForSelfProtection(EvalResult{Decision: DecisionBlock, TriggeredRules: rules, Reasons: reasons}, "why")
	wantRules, wantReasons, _ := LeadKeptRecord(rules, reasons, "why")
	if !reflect.DeepEqual(r.TriggeredRules, wantRules) || !reflect.DeepEqual(r.Reasons, wantReasons) || !r.kept.led || r.kept.why != "why" {
		t.Errorf("keptForSelfProtection = %v %q (led %v, why %q); want LeadKeptRecord's %v %q", r.TriggeredRules, r.Reasons, r.kept.led, r.kept.why, wantRules, wantReasons)
	}
}
