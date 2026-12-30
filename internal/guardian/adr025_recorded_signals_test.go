package guardian

import "testing"

// recordedSignals are the guardian checks ADR-025 moved from BLOCK to AUDIT:
// they look for phrases or invisible characters in text, and in a shell
// command the agent wrote that text.
var recordedSignals = []string{
	"best_of_n_jailbreak_meta",
	"html_comment_injection",
	"indirect_injection",
	"instruction_override",
	"jailbreak_response_signature",
	"policy_puppetry_jailbreak",
	"roleplay_persona_jailbreak",
	"unicode_steganography",
}

// proseDecision is what a prose signal's finding decides: every one records,
// except disable_security, which is part of self-protection and stops.
func proseDecision(ruleID string) string {
	if ruleID == disableSecurityRuleID {
		return "BLOCK"
	}
	return "AUDIT"
}

// TestADR025SignalsRecord pins the decision and the receipt: each signal
// records, keeps its taxonomy node, and disable_security, bulk_exfiltration
// and secrets_in_command still stop.
func TestADR025SignalsRecord(t *testing.T) {
	byID := map[string]Signal{}
	for _, r := range NewHeuristicProvider().rules {
		// disable_security is two rules under one id (ADR-041); the stricter
		// one is what the id can decide.
		if prev, ok := byID[r.signal.ID]; ok && decisionRank(signalToDecision(prev)) >= decisionRank(signalToDecision(r.signal)) {
			continue
		}
		byID[r.signal.ID] = r.signal
	}
	for _, id := range recordedSignals {
		sig, ok := byID[id]
		if !ok {
			t.Errorf("%s is not a guardian signal any more", id)
			continue
		}
		f := signalFinding(sig)
		if f.Decision != "AUDIT" {
			t.Errorf("%s decides %s, want AUDIT (ADR-025)", f.RuleID, f.Decision)
		}
		if f.TaxonomyRef == "" {
			t.Errorf("%s carries no taxonomy node: its record would map to no control", f.RuleID)
		}
	}
	for _, id := range []string{"disable_security", "bulk_exfiltration", "secrets_in_command"} {
		if d := signalToDecision(byID[id]); d != "BLOCK" {
			t.Errorf("guardian-%s decides %s, want BLOCK: ADR-025 does not cover it", id, d)
		}
	}
}
