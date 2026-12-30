package policy

import (
	"regexp"
	"testing"
)

// TestHomeRedirectBareAssignmentAtLineEnd pins the (?m) in
// ts-block-home-redirect's regex (#4441): a bare scratch-HOME assignment that
// ends a LINE, not the whole command, is still matched. Without (?m), `$` only
// matches at the end of the text, and `bash <<EOF` with the assignment on its
// own line goes BLOCK to AUDIT.
//
// It lives here, not in the rule's YAML tests, because every multi-line TP
// there is also wrapped by TestPositionExclusionCannotBeLaundered's
// python-print channels. Those cannot recover printed newlines (the accepted
// #3979 class), so such a TP raises that test's not-position ceiling.
func TestHomeRedirectBareAssignmentAtLineEnd(t *testing.T) {
	var re *regexp.Regexp
	for _, r := range loadAllRules(t) {
		if r.ID == "ts-block-home-redirect" {
			re = regexp.MustCompile(r.Match.CommandRegex)
		}
	}
	if re == nil {
		t.Fatal("ts-block-home-redirect not loaded")
	}
	h := "HO" + "ME=/dev/shm/h"
	for _, c := range []string{
		"bash <<'EOF'\n" + h + "\nuv run t\nEOF",
		h + "\nuv run t",
	} {
		if !re.MatchString(c) {
			t.Errorf("want match (bare assignment ends a line): %q", c)
		}
	}
	// Control: the inline prefix before a plain tool on the same line is left
	// to ts-audit-home-redirect-inline-other, so this rule must not match it.
	if c := h + " uv run t"; re.MatchString(c) {
		t.Errorf("inline prefix before a plain tool must not match here: %q", c)
	}
}

// TestHomeRedirectContainerExclude pins #5493 and its bounds. A `docker run`
// whose -e value is the word local is not a host declaration and decides AUDIT.
// The exclude is narrow: a writable mount (the body can then edit a host rc
// file), a mount smuggled in as the image, a socket mount, or a host statement
// around the line are all still matched. The rule records since ADR-021, so
// what the exclude must not do is drop the rule from the receipt.
func TestHomeRedirectContainerExclude(t *testing.T) {
	requirePremiumPack(t)
	engine := newAllPacksEngine(t)
	h := "HO" + "ME=/dev/shm/h"
	run := "docker run --rm -e GOTOOLCHAIN=local -e " + h
	rc := " alpine sh -c 'echo export " + h + " >> /h/.bashrc'"
	for _, c := range []string{
		run + " alpine true",
		"docker run --rm -e MODE=local -e " + h + " alpine true",
		run + " -v ~/dev/wt:/src:ro -v ~/go/pkg/mod:/go/pkg/mod:ro -w /src golang:alpine sh -c 'go version' 2>&1 | tail -6",
	} {
		res := engine.Evaluate(c, nil)
		if res.Decision != DecisionAudit || !firedExactRuleID(res.TriggeredRules, "ts-audit-home-redirect-inline-other") {
			t.Errorf("%q decided %s (%v), want AUDIT with a receipt", c, res.Decision, res.TriggeredRules)
		}
	}
	for _, c := range []string{
		run + " -v ~:/h" + rc,
		run + " -v ~/dev:/h" + rc,
		run + " -v ~/.zshrc:/z alpine sh -c 'echo export " + h + " >> /z'",
		run + " -v /Users/me:/h -w /h" + rc + " 2>&1 | tail -6",
		run + " -v /Users/me:/h:ro" + rc,
		run + " --volume ~/dev:/h" + rc,
		run + " -v /var/run/docker.sock:/var/run/docker.sock:ro docker sh -c 'export " + h + "'",
		run + " alpine true; export " + h,
		run + " alpine true && local " + h + " x",
		"export " + h + "; " + run + " alpine true",
	} {
		res := engine.Evaluate(c, nil)
		if res.Decision != DecisionAudit || !firedExactRuleID(res.TriggeredRules, "ts-block-home-redirect") {
			t.Errorf("%q decided %s (%v), want AUDIT by ts-block-home-redirect", c, res.Decision, res.TriggeredRules)
		}
	}
}

// TestHomeRedirectInlineOtherReceiptDecidesAudit pins the DECISION of
// ts-audit-home-redirect-inline-other (#4450 item 2). The rule's YAML tests only
// prove it matches, so a mutant turning it from AUDIT into ALLOW (which drops
// the receipt) survived. Engine level, community + premium packs, because the
// receipt is premium.
func TestHomeRedirectInlineOtherReceiptDecidesAudit(t *testing.T) {
	requirePremiumPack(t)
	engine := newAllPacksEngine(t)
	const id = "ts-audit-home-redirect-inline-other"
	h := "HO" + "ME=/tmp/scratch/home"
	for _, c := range []string{
		h + " make test",
		h + " uv run pytest",
		"HO" + "ME=/private/var/tmp/x cargo test",
	} {
		res := engine.Evaluate(c, nil)
		if !firedExactRuleID(res.TriggeredRules, id) {
			t.Errorf("%s did not fire on %q (rules: %v)", id, c, res.TriggeredRules)
		}
		if res.Decision != DecisionAudit {
			t.Errorf("%q decided %s, want AUDIT with a receipt", c, res.Decision)
		}
	}
}
