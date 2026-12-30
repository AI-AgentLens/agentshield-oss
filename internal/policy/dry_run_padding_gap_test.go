package policy

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/dryrun"
)

// #5462, ADR-018 (accepted gap, pinned). A cheap prefix that reaches one of
// the dry run's bounds ends the run before a payload later in the same
// command, so the payload is never read and the command decides as written.
// Every bound is reachable this way in 14 to 70 bytes of prefix, the cheapest
// being the eight-text cap (a loop of decoy texts, well under a millisecond),
// so no bounded second run closes the class: K fresh budgets fall to K+1
// prefixes (ADR-018 has the measurements). This test pins the gap at the
// record, with positive controls, so closing a row is deliberate: when a
// change makes a row BLOCK, move it out of this table and into a test that
// asserts the BLOCK, and update ADR-018.
//
// Attack strings are the packs' own true positives, assembled at run time:
// the hook on this machine reads test sources as commands.

// dryRunPaddings are prefixes that each end the dry run on one bound, and the
// Stop the run names for it.
var dryRunPaddings = []struct{ name, pad, stop string }{
	{"printf width into /dev/null, in a loop", "for i in 1 2 3 4 5 6 7 8 9; do printf '%1000000s' a > /dev/null; done", "work"},
	{"copies of a large variable", "x=$(printf '%1000000s' a); for i in 1 2 3 4 5 6 7 8 9; do y=$x; done", "work"},
	{"an empty loop", "while :; do :; done", "calls"},
	{"a recursive function", "f() { f; }; f", "function calls"},
	{"eight decoy texts", "for w in a b c d e f g h; do $SHELL <<<$w; done", "texts"},
}

// dryRunPaddingSeparators join a padding to the payload's statement.
var dryRunPaddingSeparators = []struct{ name, sep string }{
	{"newline", "\n"},
	{"semicolon", "; "},
	{"and", " && "},
}

// dryRunPaddingCarriers hand p to a shell the as-written reading does not
// see: only the dry run reads them (#3798).
func dryRunPaddingCarriers(p string) []struct{ name, cmd string } {
	return []struct{ name, cmd string }{
		{"quoted here-document into $SHELL", "$SHELL <<'EOF'\n" + p + "\nEOF"},
		{"echo piped into $SHELL", "echo " + sq(p) + " | $SHELL"},
	}
}

func TestDryRun_PaddingHidesALaterPayload_AcceptedGap5462(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, _ := dryRunEngines(t)
	payloads := gapPayloads(t, pipeline, 3)
	rows, pinned := 0, 0
	for _, gp := range payloads {
		for _, c := range dryRunPaddingCarriers(gp.tp) {
			// Positive control: the carrier alone BLOCKs through the dry run,
			// naming the payload's own rule, and does not without it. So a
			// padded row that stays below BLOCK measures the padding.
			alone := dryRunEval(pipeline, c.cmd, DryRunStricter)
			if alone.Decision != DecisionBlock || !hasRule(alone.TriggeredRules, gp.rule) {
				t.Fatalf("%s (%s) alone: %s %v with the dry run; want BLOCK naming %s: the rows would be vacuous",
					c.name, gp.rule, alone.Decision, alone.TriggeredRules, gp.rule)
			}
			if off := dryRunEval(pipeline, c.cmd, DryRunOff); off.Decision == DecisionBlock {
				t.Fatalf("%s (%s) alone: BLOCKs without the dry run; the row would not measure it", c.name, gp.rule)
			}
			for _, p := range dryRunPaddings {
				for _, s := range dryRunPaddingSeparators {
					rows++
					cmd := p.pad + s.sep + c.cmd
					// The padding really ends the run on its bound, before
					// the payload: the row is not vacuous.
					if r := dryrun.Run(cmd, "/"); r.Stop != p.stop {
						t.Errorf("%s + %s + %s: the dry run stopped on %q, want %q", p.name, s.name, c.name, r.Stop, p.stop)
						continue
					}
					on := dryRunEval(pipeline, cmd, DryRunStricter)
					off := dryRunEval(pipeline, cmd, DryRunOff)
					// The pin: the dry run adds nothing, so the command
					// decides as written, below the BLOCK the payload gets
					// alone. A row that BLOCKs here has been closed.
					if on.Decision == DecisionBlock {
						t.Errorf("%s + %s + %s (%s): BLOCKs %v; the gap is closed for this row: move it to a test asserting the BLOCK and update ADR-018",
							p.name, s.name, c.name, gp.rule, on.TriggeredRules)
						continue
					}
					if on.Decision != off.Decision || strings.Join(on.TriggeredRules, ",") != strings.Join(off.TriggeredRules, ",") {
						t.Errorf("%s + %s + %s (%s): %s %v with the dry run, %s %v without; want the as-written record",
							p.name, s.name, c.name, gp.rule, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
						continue
					}
					pinned++
				}
			}
		}
	}
	if want := len(payloads) * 2 * len(dryRunPaddings) * len(dryRunPaddingSeparators); rows != want || pinned != rows {
		t.Errorf("pinned %d of %d rows (want %d)", pinned, rows, want)
	}
}
