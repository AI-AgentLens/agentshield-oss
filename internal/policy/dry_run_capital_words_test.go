package policy

import (
	"slices"
	"strings"
	"testing"
)

// #5609: on a case-insensitive disk (macOS by default) `ECHO '<script>' | BASH`
// runs both programs. The dry run knows its programs in lower case, so it also
// reads the command with its program words lowered. The payload is a pack's own
// true positive that only the dry run can read there.
func TestDryRun_CapitalProgramWords_5609(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e, _ := dryRunEngines(t)
	for _, gp := range substitutedProgramPayloads(t, e, 3) {
		t.Logf("payload of %s", gp.rule)
		hd := " <<'EOF'"
		body := "\n" + gp.tp + "\nEOF\n"
		for _, cmd := range []string{
			"ECHO " + sq(gp.tp) + " | bash",
			"/bin/ECHO " + sq(gp.tp) + " | BASH",
			"PRINTF '%s\\n' " + sq(gp.tp) + " > x.sh && Bash x.sh",
			"CAT" + hd + " | bash" + body,
			"CAT > x.sh" + hd + body + "SH x.sh",
			`BASH -c "$(CAT` + hd + body + `)"`,
		} {
			on := dryRunEval(e, cmd, DryRunStricter)
			if on.Decision != DecisionBlock || !hasRule(on.TriggeredRules, gp.rule) {
				t.Errorf("%q: %s %v; want BLOCK naming %s", cmd, on.Decision, on.TriggeredRules, gp.rule)
			}
		}
		for _, cmd := range []string{
			"ECHO " + sq(gp.tp),
			"ECHO " + sq(gp.tp) + " | GREP x",
			"GIT commit -m " + sq(gp.tp),
		} {
			off, on := dryRunEval(e, cmd, DryRunOff), dryRunEval(e, cmd, DryRunStricter)
			if on.Decision != off.Decision || !slices.Equal(on.TriggeredRules, off.TriggeredRules) {
				t.Errorf("nothing runs it, %q: %s %v with the dry run, %s %v without", cmd, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
			}
		}
	}
}

// A builtin exists in lower case only: `EVAL` runs no eval. Its lowered reading
// can raise the decision, as the reading of ADR-013 does, and gives the record
// no name when it does not.
func TestDryRun_CapitalBuiltinNamesNothing_5609(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e, _ := dryRunEngines(t)
	var tp, rule string
	for _, r := range e.Policy().Rules {
		if r.Decision != DecisionAudit || r.Tests == nil || rule != "" {
			continue
		}
		for _, c := range r.Tests.TP {
			if strings.ContainsAny(c, "\n'\\\"$") {
				continue
			}
			low := dryRunEval(e, "eval "+sq(c), DryRunStricter)
			up := dryRunEval(e, "EVAL "+sq(c), DryRunOff)
			if plainAudit(low) && hasRule(low.TriggeredRules, r.ID) && plainAudit(up) && !hasRule(up.TriggeredRules, r.ID) {
				tp, rule = c, r.ID
				break
			}
		}
	}
	if rule == "" {
		t.Fatal("no AUDIT rule only eval's reading names: the test would be vacuous")
	}
	for _, cmd := range []string{"EVAL " + sq(tp)} {
		if up := dryRunEval(e, cmd, DryRunStricter); hasRule(up.TriggeredRules, rule) {
			t.Errorf("%q lowers a builtin no shell knows, and its record names %s: %v", cmd, rule, up.TriggeredRules)
		}
	}
}
