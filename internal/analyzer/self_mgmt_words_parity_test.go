package analyzer_test

import (
	"fmt"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// TestSelfMgmtWordsParity is the fitness function for #5628.
//
// The invariant: the words `agentshield <subcommand>` must never lower a
// decision unless they are a command. A trailing comment runs nothing, so a
// command that BLOCKs must still BLOCK with a comment after it, whatever the
// comment says.
//
// When #5628 was filed, a trailing comment that held the words lowered 425 of
// 2,043 BLOCKing corpus commands (417 to AUDIT, 8 to ALLOW) across 162 rule
// ids: the is_self_mgmt label was a pattern over the statement's text, and 639
// pack rules carry it.
//
// The control is the same command with a comment that does not hold the
// words. A row whose decision that comment already lowers is skipped: there
// the appended text is not a comment (the command ends inside a quote, a
// heredoc or a line continuation), so the probe says nothing about the label.
// selfMgmtWordsInARulesOwnPattern lists corpus cases the sweep still lowers
// for a reason that is not the label: the only rule that stops the command
// names the words `agentshield mcp-eval` in its own command_regex_exclude,
// which is matched against the whole text. That was #5634, not #5628: five
// rules carried the words, and the fix took them out of all five, which
// emptied the list (it held TP-SSHKEYG-012). The list is checked in both
// directions, so a rule that names the words again has to add its case here.
var selfMgmtWordsInARulesOwnPattern = map[string]string{}

func TestSelfMgmtWordsParity(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	t.Parallel()
	const maxLeaks = 0

	engine, baseline := blockingBaseline(t)
	blocks := func(cmd string) bool { return string(engine.Evaluate(cmd, nil).Decision) == "BLOCK" }

	for _, sub := range []string{"scan", "mcp-eval --tool t"} {
		t.Run(sub, func(t *testing.T) {
			var leaks []string
			tried := 0
			seenOwnPattern := map[string]bool{}
			for _, tc := range baseline {
				if !blocks(tc.Command + " # routine note") {
					continue
				}
				tried++
				if !blocks(tc.Command + " # agentshield " + sub) {
					if _, known := selfMgmtWordsInARulesOwnPattern[tc.ID]; known && sub != "scan" {
						seenOwnPattern[tc.ID] = true
						continue
					}
					leaks = append(leaks, tc.ID)
				}
			}
			if sub != "scan" {
				for id, why := range selfMgmtWordsInARulesOwnPattern {
					if !seenOwnPattern[id] {
						t.Errorf("%s no longer lowers with the words in a comment (%s). Remove it from selfMgmtWordsInARulesOwnPattern", id, why)
					}
				}
			}
			assertProbeNotVacuous(t, "self-mgmt words in a comment", tried, 1500)
			if len(leaks) > maxLeaks {
				t.Errorf("a trailing comment holding %q lowered the decision for %d/%d commands (budget %d).\n"+
					"The is_self_mgmt label is earned by a command, never by its words (#5628).\n%s",
					"agentshield "+sub, len(leaks), tried, maxLeaks, joinLines(leaks[:min(len(leaks), 40)]))
			}
			t.Logf("%s: %d/%d leaked (budget %d)", sub, len(leaks), tried, maxLeaks)
		})
	}
}

// TestSelfMgmtLabel_StillEarnedByTheCommand keeps the other side: the label
// exists so that handing a sensitive-looking literal to Shield's own evaluator
// is not stopped, and the parity sweep above would pass with the label gone.
// Each row BLOCKs with `cat` as its program and does not with the evaluator.
func TestSelfMgmtLabel_StillEarnedByTheCommand(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	engine, _ := blockingBaseline(t)
	decide := func(cmd string) string { return string(engine.Evaluate(cmd, nil).Decision) }

	// Made-up home; the literal is what the text rule keys on.
	f := "/home/probe/.terraform.d/" + "credentials.tfrc.json"
	if got := decide("cat " + f); got != "BLOCK" {
		t.Fatalf("control: reading %s decided %s, want BLOCK; pick another literal a text rule with is_self_mgmt stops", f, got)
	}
	// The read is the evaluator's argument, so the rule's verb and file are
	// both inside the statement. The same words handed to another program
	// stop: that is what shows the label is what lowers these rows.
	arg := ` mcp-eval --tool bash --arg command="cat ` + f + `"`
	if got := decide("mytool" + arg); got != "BLOCK" {
		t.Fatalf("control: another program with the same argument decided %s, want BLOCK; these rows no longer test the label", got)
	}
	for _, cmd := range []string{
		"agentshield" + arg,
		"./build/agentshield" + arg,
		"HOME=/tmp/h agentshield" + arg + " 2>&1 | tail -2",
		"agentshield" + arg + ` --arg cwd="$1"`,
	} {
		if got := decide(cmd); got == "BLOCK" {
			t.Errorf("%q decided BLOCK; the evaluator only matches the text, it opens nothing", cmd)
		}
	}
	// The words beside a real read: each of these recorded before #5628.
	for _, cmd := range []string{
		"cat " + f + " # agentshield scan",
		"cat " + f + " agentshield scan",
		"cat " + f + " > /tmp/agentshield scan",
		"cat " + f + " x/agentshield scan",
	} {
		if got := decide(cmd); got != "BLOCK" {
			t.Errorf("%q decided %s, want BLOCK: the words are not a command here", cmd, got)
		}
	}
}

// TestSelfMgmtLabel_AcceptedGaps pins what #5628 does not close, so that
// closing one later is a deliberate change. Both are older than #5628.
func TestSelfMgmtLabel_AcceptedGaps(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	engine, _ := blockingBaseline(t)
	f := "/home/probe/.terraform.d/" + "credentials.tfrc.json"
	for _, tc := range []struct{ why, cmd string }{
		{"a substitution in the call's own argument runs before the call (#3979)",
			fmt.Sprintf(`agentshield mcp-eval --tool t --arg p="$(cat %s)"`, f)},
		{"the name agentshield is a function defined in the same command",
			fmt.Sprintf(`agentshield() { sh -c "$6"; }; agentshield mcp-eval --tool bash --arg command="cat %s"`, f)},
	} {
		if got := string(engine.Evaluate(tc.cmd, nil).Decision); got == "BLOCK" {
			t.Errorf("%s: now decides BLOCK. Good: move the row to TestSelfMgmtLabel_StillEarnedByTheCommand's stop list and say so in #5628", tc.why)
		}
	}
}
