package policy

import (
	"strings"
	"testing"
)

// #5590: a program a shell gets from `$(cat <<'EOF' … EOF)` decides as the
// program would. The dry run knows no external cat's output, so a rule that
// reads the parsed command never saw it. Payloads are the packs' own true
// positives, read at run time.

// substitutedProgram is the payload handed to a shell through a substitution
// that prints a here-document.
func substitutedProgram(p string) []struct{ name, cmd string } {
	hd := "$(cat <<'EOF'\n" + p + "\nEOF\n)"
	return []struct{ name, cmd string }{
		{"bash -c", `bash -c "` + hd + `"`},
		{"sh -c behind sudo", `sudo sh -c "` + hd + `"`},
		{"eval", `eval "` + hd + `"`},
		{"a variable, eval", "V=" + hd + "\neval \"$V\""},
		{"a variable, bash -c", "V=" + hd + "\nbash -c \"$V\""},
		{"after set -e", `bash -c "set -e; ` + hd + `"`},
	}
}

// notAProgram is the same here-document where no shell runs it.
func notAProgram(p string) []string {
	hd := "$(cat <<'EOF'\n" + p + "\nEOF\n)"
	return []string{
		`echo "` + hd + `"`,
		`git commit -m "` + hd + `"`,
		`gh issue comment 1 --body "` + hd + `"`,
		"V=" + hd + "\necho \"$V\"",
		"V=" + hd + "\nV=ls\neval \"$V\"",
	}
}

func substitutedProgramPayloads(t *testing.T, e *Engine, n int) []gapPayload {
	t.Helper()
	var out []gapPayload
	for _, r := range e.Policy().Rules {
		if len(out) == n {
			break
		}
		if r.Decision != DecisionBlock || r.Tests == nil {
			continue
		}
		for _, tp := range r.Tests.TP {
			if strings.ContainsAny(tp, "\n'") || strings.Contains(tp, "EOF") {
				continue
			}
			bare := dryRunEval(e, tp, DryRunOff)
			if bare.Decision != DecisionBlock || !hasRule(bare.TriggeredRules, r.ID) {
				continue
			}
			gap := true
			for _, sh := range substitutedProgram(tp) {
				if dryRunEval(e, sh.cmd, DryRunOff).Decision == DecisionBlock {
					gap = false
					break
				}
			}
			if gap {
				out = append(out, gapPayload{rule: r.ID, tp: tp})
				break
			}
		}
	}
	if len(out) < n {
		t.Fatalf("found %d payloads only this layer can read, want %d: the rows would be vacuous", len(out), n)
	}
	return out
}

func TestDryRun_SubstitutedProgram_5590(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, regexOnly := dryRunEngines(t)
	for _, gp := range substitutedProgramPayloads(t, pipeline, 3) {
		t.Logf("payload of %s", gp.rule)
		for _, sh := range substitutedProgram(gp.tp) {
			on := dryRunEval(pipeline, sh.cmd, DryRunStricter)
			if on.Decision != DecisionBlock || !hasRule(on.TriggeredRules, gp.rule) {
				t.Errorf("%s (%s): decided %s %v; want BLOCK naming the payload's own rule", sh.name, gp.rule, on.Decision, on.TriggeredRules)
			}
			noted := false
			for _, n := range on.Notes {
				noted = noted || n.Detail == "a here-document printed by a substitution reached a shell"
				if strings.Contains(n.Detail, gp.tp) {
					t.Errorf("%s (%s): a note quotes the payload", sh.name, gp.rule)
				}
			}
			if !noted {
				t.Errorf("%s (%s): no note says how the text reached its shell: %+v", sh.name, gp.rule, on.Notes)
			}
			if ro, rn := dryRunEval(regexOnly, sh.cmd, DryRunOff), dryRunEval(regexOnly, sh.cmd, DryRunStricter); preDowngradeRank(rn) < preDowngradeRank(ro) {
				t.Errorf("%s (%s), regex-only: %s with the layer, %s without: lower", sh.name, gp.rule, rn.Decision, ro.Decision)
			}
		}
		for _, cmd := range notAProgram(gp.tp) {
			off, on := dryRunEval(pipeline, cmd, DryRunOff), dryRunEval(pipeline, cmd, DryRunStricter)
			if on.Decision != off.Decision || strings.Join(on.TriggeredRules, ",") != strings.Join(off.TriggeredRules, ",") {
				t.Errorf("nothing runs it, %q: %s %v with the layer, %s %v without; want the same record", cmd, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
			}
		}
	}
}

// #5555: a program written out for a shell decides as it does when typed, also
// where the dry run does not reach the call. The controls hold the same text at
// the same place, and no shell gets it.
func TestDryRun_LiteralProgram_5555(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e, _ := dryRunEngines(t)
	inBranch := func(c string) string { return `if [ -n "$CI" ]; then ` + c + `; fi` }
	padding := ""
	for i := range 9 {
		padding += "bash -c 'echo step " + strings.Repeat("i", i+1) + "'\n"
	}
	missed := 0
	for _, r := range e.Policy().Rules {
		if missed == 3 {
			break
		}
		if r.Decision != DecisionBlock || r.Tests == nil {
			continue
		}
		for _, tp := range r.Tests.TP {
			q := "'" + tp + "'"
			if strings.ContainsAny(tp, "\n'") || dryRunEval(e, tp, DryRunOff).Decision != DecisionBlock ||
				dryRunEval(e, inBranch("bash -c "+q), DryRunOff).Decision == DecisionBlock {
				continue // stops without this layer, or not at all
			}
			missed++
			for _, cmd := range []string{
				inBranch("bash -c " + q),
				inBranch("sudo sh -c " + q),
				inBranch("eval " + q),
				"V=" + q + "\n" + inBranch(`eval "$V"`),
				"f() { bash -c " + q + "; }",
				padding + "bash -c " + q,
			} {
				on := dryRunEval(e, cmd, DryRunStricter)
				if on.Decision != DecisionBlock || !hasRule(on.TriggeredRules, r.ID) {
					t.Errorf("%s: %q decided %s %v; want BLOCK naming the payload's own rule", r.ID, cmd, on.Decision, on.TriggeredRules)
				}
			}
			for _, cmd := range []string{
				inBranch("echo " + q),
				inBranch("git commit -m " + q),
				inBranch(`bash -c 'echo "$1"' _ ` + q),
				"V=" + q + "\nV=ls\n" + inBranch(`eval "$V"`),
			} {
				if on, off := dryRunEval(e, cmd, DryRunStricter), dryRunEval(e, cmd, DryRunOff); on.Decision != off.Decision {
					t.Errorf("%s: no shell gets it, %q: %s with the layer, %s without", r.ID, cmd, on.Decision, off.Decision)
				}
			}
			break
		}
	}
	if missed < 3 {
		t.Fatalf("%d rules only this layer can read here, want 3: the rows would be vacuous", missed)
	}
}
