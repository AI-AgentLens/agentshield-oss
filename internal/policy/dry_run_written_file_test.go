package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/dryrun"
)

// #5444: a script the command writes into a file and then runs, in the same
// command, decides as the script would. Before #5444 the dry run discarded
// every write, so a rule that reads the parsed command (a structural rule)
// never saw the script: `printf '%s\n' '<tp>' > x.sh && sh x.sh` decided
// AUDIT where `<tp>` BLOCKs. Attack strings come from the packs' own true
// positives at run time: the hook on this machine reads test sources as
// commands.

// writtenThenRun is the payload written into a file and then run, in the
// spellings of #5444's table and the ones beside them.
func writtenThenRun(p string) []struct{ name, cmd string } {
	hd := func(target string) string { return "cat > " + target + " <<'EOF'\n" + p + "\nEOF\n" }
	return []struct{ name, cmd string }{
		{"heredoc into cat, bash", hd("x.sh") + "bash x.sh"},
		{"heredoc into cat under /tmp, bash", hd("/tmp/x.sh") + "bash /tmp/x.sh"},
		{"echo, bash", "echo " + sq(p) + " > x.sh; bash x.sh"},
		{"echo under /tmp, bash", "echo " + sq(p) + " > /tmp/x.sh; bash /tmp/x.sh"},
		{"printf, sh", "printf '%s\\n' " + sq(p) + " > /tmp/x.sh && sh /tmp/x.sh"},
		{"tee, sh", "echo " + sq(p) + " | tee /tmp/x.sh >/dev/null; sh /tmp/x.sh"},
		{"heredoc into cat, source", hd("x.sh") + "source x.sh"},
		{"printf, dot", "printf '%s\\n' " + sq(p) + " > /tmp/x.sh; . /tmp/x.sh"},
		{"chmod, run by its path", "printf '%s\\n' " + sq(p) + " > x.sh && chmod +x x.sh && ./x.sh"},
		{"#!/bin/bash, run by its path", "printf '#!/bin/bash\\n%s\\n' " + sq(p) + " > /tmp/x.sh; chmod +x /tmp/x.sh; /tmp/x.sh"},
		{"the file on bash's stdin", "echo " + sq(p) + " > /tmp/x.sh; bash < /tmp/x.sh"},
		{"source --", "echo " + sq(p) + " > /tmp/x.sh; source -- /tmp/x.sh"},
		{"the file through cat into bash", "echo " + sq(p) + " > /tmp/x.sh; cat /tmp/x.sh | bash"},
		{"heredoc through cat into bash", "cat <<'EOF' | bash\n" + p + "\nEOF"},
		{"heredoc through tee into sudo sh", "tee /tmp/x.sh <<'EOF' | sudo sh\n" + p + "\nEOF"},
		{"a file named bash, run by its path", "echo " + sq(p) + " > /tmp/bash; chmod +x /tmp/bash; /tmp/bash"},
	}
}

// writtenThenRunGaps are the same file reaching a shell in ways the dry run
// does not read (internal/dryrun/files.go): pinned at the record without the
// dry run, so closing one is deliberate.
func writtenThenRunGaps(p string) []string {
	return []string{
		"echo " + sq(p) + " > x.sh; f=x.sh; bash < $f",
		"cd /tmp; echo " + sq(p) + " > x.sh; bash -c 'bash x.sh'",
	}
}

// writtenThenRunPayloads returns up to n rule true positives that BLOCK bare
// and that no reading but the dry run's sees once written into a file and
// run: the gap #5444 closes, so a row that BLOCKs measures the layer.
func writtenThenRunPayloads(t *testing.T, e *Engine, n int) []gapPayload {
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
			for _, sh := range writtenThenRun(tp) {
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
		t.Fatalf("found %d payloads that only the dry run can read once written to a file, want %d: the rows would be vacuous", len(out), n)
	}
	return out
}

func TestDryRun_WrittenThenRun_5444(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, regexOnly := dryRunEngines(t)
	for _, gp := range writtenThenRunPayloads(t, pipeline, 3) {
		t.Logf("payload of %s", gp.rule)
		for _, sh := range writtenThenRun(gp.tp) {
			off := dryRunEval(pipeline, sh.cmd, DryRunOff)
			on := dryRunEval(pipeline, sh.cmd, DryRunStricter)
			if on.Decision != DecisionBlock || !hasRule(on.TriggeredRules, gp.rule) {
				t.Errorf("%s (%s): decided %s %v with the dry run (%s without); want BLOCK naming %s, the payload's own rule",
					sh.name, gp.rule, on.Decision, on.TriggeredRules, off.Decision, gp.rule)
			}
			if !hasDryRunNote(on) {
				t.Errorf("%s (%s): BLOCKs without a dry_run note: %+v", sh.name, gp.rule, on.Notes)
			}
			// The regex-only fallback reads no structural rule; the dry run
			// still never lowers it.
			if ro, rn := dryRunEval(regexOnly, sh.cmd, DryRunOff), dryRunEval(regexOnly, sh.cmd, DryRunStricter); preDowngradeRank(rn) < preDowngradeRank(ro) {
				t.Errorf("%s (%s), regex-only: %s with the dry run, %s without: lower", sh.name, gp.rule, rn.Decision, ro.Decision)
			}
		}
		// A file nothing runs stays as written, and the gaps decide as
		// without the dry run: the record is the one without it.
		for _, cmd := range append(writtenThenRunGaps(gp.tp), []string{
			"cat > x.sh <<'EOF'\n" + gp.tp + "\nEOF",
			"echo " + sq(gp.tp) + " > /tmp/x.sh",
			"echo " + sq(gp.tp) + " | tee /tmp/x.sh",
			"cat <<'EOF' | gh issue comment 1 --body-file -\n" + gp.tp + "\nEOF",
			"cat <<'EOF' | bash -n\n" + gp.tp + "\nEOF",
			"echo " + sq(gp.tp) + " > x.sh; bash y.sh",
			"echo " + sq(gp.tp) + " > x.sh; bash -n x.sh",
			"echo " + sq(gp.tp) + " > x.sh; python3 x.sh",
		}...) {
			off := dryRunEval(pipeline, cmd, DryRunOff)
			on := dryRunEval(pipeline, cmd, DryRunStricter)
			if on.Decision != off.Decision || strings.Join(on.TriggeredRules, ",") != strings.Join(off.TriggeredRules, ",") {
				t.Errorf("negative control %q: %s %v with the dry run, %s %v without; want the same record", cmd, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
			}
		}
		// Another command line that runs the file is not this one: Shield
		// keeps nothing between evaluations (ADR-002).
		write := dryRunEval(pipeline, "echo "+sq(gp.tp)+" > /tmp/x.sh", DryRunStricter)
		run := dryRunEval(pipeline, "bash /tmp/x.sh", DryRunStricter)
		if write.Decision == DecisionBlock || run.Decision == DecisionBlock {
			t.Errorf("%s: writing then running in two evaluations decided %s, %s; want neither to BLOCK", gp.rule, write.Decision, run.Decision)
		}
	}
}

// The note says how the text reached its shell, and never quotes it.
func TestDryRun_WrittenThenRun_NoteNamesTheFile(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, _ := dryRunEngines(t)
	gp := writtenThenRunPayloads(t, pipeline, 1)[0]
	for cmd, want := range map[string]string{
		"echo " + sq(gp.tp) + " > x.sh; bash x.sh":   "a file the command wrote reached a shell",
		"echo " + sq(gp.tp) + " > x.sh; source x.sh": "a file the command wrote reached source",
	} {
		on := dryRunEval(pipeline, cmd, DryRunStricter)
		found := false
		for _, n := range on.Notes {
			if strings.Contains(n.Detail, gp.tp) {
				t.Errorf("%q: a note quotes the payload: %q", cmd, n.Detail)
			}
			if n.Detail == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: notes %+v; want one saying %q", cmd, on.Notes, want)
		}
	}
}

// #5459 review, C5: the ADR-006 amplification check runs over the run's own
// texts first, exactly as before side readings existed, and over all texts
// only before the side texts are read. So a side reading that amplifies
// cannot replace the record of a payload the run finds on its own, and one
// that amplifies alone still meets the rule before it is read.
func TestDryRun_SideTextsMeetTheAmplificationCheckAfterTheRunsOwn(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := amplificationEngine(t, "enforce", true)
	// 200 lines appended to a file, then run: about 10 KB of side text from
	// a command of about 150 bytes.
	side := "i=0; while [ $i -lt 200 ]; do echo 'echo " + strings.Repeat("a", 45) + "' >> /tmp/aa; i=$((i+1)); done; bash /tmp/aa"
	// The review's probe: a here-document to $SHELL that only the dry run
	// reads (a structural rule's action, assembled at run time).
	own := "$SHELL <<'EOF'\nrm " + "--recursive --force /\nEOF\n"
	if off := dryRunEval(e, own+side, DryRunOff); off.Decision == DecisionBlock {
		t.Fatalf("BLOCKs without the dry run (%v): the row no longer tests the dry run", off.TriggeredRules)
	}
	alone, _ := evalAmplified(e, own)
	if alone.Decision != DecisionBlock || slices.Contains(alone.TriggeredRules, amplifiedRuleID) {
		t.Fatalf("the payload alone decides %s %v; want BLOCK by its own rules", alone.Decision, alone.TriggeredRules)
	}

	found := dryrun.Run(own+side, "/tmp")
	ownTexts := found.Texts[:len(found.Texts)-found.Side]
	if _, amplified := dryRunAmplified(own+side, ownTexts); amplified || found.Side == 0 {
		t.Fatalf("own texts amplified=%v, %d side texts: the row no longer tests the order", amplified, found.Side)
	}
	if _, amplified := dryRunAmplified(own+side, found.Texts); !amplified {
		t.Fatalf("all %d texts do not amplify the command: the row no longer tests the order", len(found.Texts))
	}
	r, _ := evalAmplified(e, own+side)
	if r.Decision != DecisionBlock || !slices.Equal(r.TriggeredRules, alone.TriggeredRules) {
		t.Errorf("own payload plus amplifying side texts: %s %v; want BLOCK %v, the payload's record without the side reading", r.Decision, r.TriggeredRules, alone.TriggeredRules)
	}
	for _, n := range r.Notes {
		if strings.Contains(n.Detail, "bytes of shell input") {
			t.Errorf("an amplification note on a call the run's own text decided: %q", n.Detail)
		}
	}
	// The side texts alone: the rule decides before any is read.
	if r, _ := evalAmplified(e, side); r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, amplifiedRuleID) {
		t.Errorf("amplifying side texts alone: %s %v; want BLOCK by %s", r.Decision, r.TriggeredRules, amplifiedRuleID)
	}
}
