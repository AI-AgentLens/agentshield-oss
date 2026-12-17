package analyzer

import "testing"

// #5413 with #4400: the per-statement retry matches a restricting rule
// against each statement's and executed body's group alternatives, so a
// restricting rule's position exclusion must subtract against them too. A
// payload hidden in such a group must cancel the exclusion, or the
// exclusion is decided on a needle alone. An ALLOW rule does not get them:
// cancelling its exclusion would loosen the decision.
func TestRedactedForms_GroupAlternativesForRestrictingRulesOnly(t *testing.T) {
	cmd := `echo "$(cat /t/{k,' '}/f)"; ls`
	want := "cat /t/k/f"
	has := func(forms []string) bool {
		for _, f := range forms {
			if f == want {
				return true
			}
		}
		return false
	}
	ctx := NewStatementFoldContext(cmd)
	if !has(redactedForms(cmd, ctx.withGroupForms())) {
		t.Errorf("restricting rule: redacted forms of %q lack %q", cmd, want)
	}
	if has(redactedForms(cmd, ctx)) {
		t.Errorf("ALLOW rule: redacted forms of %q gained %q", cmd, want)
	}
	if has(redactedForms(cmd, ctx.withRestrictForms())) {
		t.Errorf("withRestrictForms alone must not add group forms; withGroupForms does")
	}
}
