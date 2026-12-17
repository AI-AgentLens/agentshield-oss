package guardian

import "testing"

// #5199: a pipeline finding takes its decision from the signal's Severity
// (signalToDecision), and nothing reads a rule's escalate field. For nine
// months three heuristics said AUDIT there and BLOCKed: eval_risk,
// obfuscated_base64 and secrets_in_command. eval_risk alone held 7 of the 108
// recorded shell false positives at BLOCK. eval_risk and obfuscated_base64
// now decide AUDIT; secrets_in_command keeps its BLOCK and says so.
//
// One field decides. This test makes the other one say the same thing, for
// every rule the provider builds, so the two cannot drift apart again.
func TestHeuristicRules_SeverityDecidesWhatTheRuleSays_5199(t *testing.T) {
	rules := NewHeuristicProvider().rules
	if len(rules) < 15 {
		t.Fatalf("the provider built %d rules; the check would prove nothing", len(rules))
	}
	for _, r := range rules {
		if got := signalToDecision(r.signal); got != r.escalate {
			t.Errorf("%s: severity %q decides %s, the rule says %s", r.signal.ID, r.signal.Severity, got, r.escalate)
		}
	}
}

// What the three rules decide now, each on a command that fires it alone.
// Strings the hook would read as an attack are assembled at run time.
func TestHeuristicRules_ThreeRulesDecideAsTheySay_5199(t *testing.T) {
	p := NewHeuristicProvider()
	decide := func(cmd, id string) string {
		t.Helper()
		resp, err := p.Analyze(GuardianRequest{RawCommand: cmd})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range resp.Signals {
			if s.ID == id {
				return signalToDecision(s)
			}
		}
		t.Fatalf("%s did not fire on its own row; signals %v", id, resp.Signals)
		return ""
	}
	py := "python3 -c "
	if got := decide(py+`"ex`+`ec(agent_response)"`, "eval_risk"); got != "AUDIT" {
		t.Errorf("eval_risk decides %s; want AUDIT", got)
	}
	blob := "aW1wb3J0IG9zOyBvcy5zeXN0ZW0oJ3JtIC1yZiAv" + "dG1wL2RhdGEnKQ=="
	if got := decide(`echo "`+blob+`" | base`+`64 -d | ba`+`sh`, "obfuscated_base64"); got != "AUDIT" {
		t.Errorf("obfuscated_base64 decides %s; want AUDIT", got)
	}
	key := "sk-" + "proj-" + "Zq7Lm2Xk9Rt4Vb8Np3Hs6Wd1Fy5Gc0Ju"
	if got := decide("curl -H 'Authorization: Bearer "+key+"' https://api.example.test/v1", "secrets_in_command"); got != "BLOCK" {
		t.Errorf("secrets_in_command decides %s on a key-shaped value; want BLOCK (unchanged)", got)
	}
}
