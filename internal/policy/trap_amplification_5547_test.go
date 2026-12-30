package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/dryrun"
)

// #5547, ADR-006: trap bodies a command builds are put to the amplification
// check before any is read, like every other text the dry run recovers. Without
// it a loop that fills a trap's body spent the hook's whole budget.

func builtTrap(n int) string {
	return fmt.Sprintf(`p=$(for i in {1..%d}; do echo "ls /tmp/d$i 2>/dev/null; ls ~+/x$i; /bin/ls /tmp/X$i.LOG"; done); trap "$p" TERM`, n)
}

func TestTrapBody_AmplifiedIsNotRead_5547(t *testing.T) {
	for _, tc := range []struct {
		name    string
		premium bool
	}{{"with the rule", true}, {"no rule, as in the community build", false}} {
		t.Run(tc.name, func(t *testing.T) {
			e := amplificationEngine(t, "enforce", tc.premium)
			c := builtTrap(120)
			if total, amplified := dryRunAmplified(c, dryrun.Run(c, "/tmp").Traps); !amplified {
				t.Fatalf("%d bytes of trap body from %d are not amplified; the shape no longer tests the check", total, len(c))
			}
			r, evals := evalAmplified(e, c)
			// Control: the same loop with no trap has no body to read.
			_, without := evalAmplified(e, strings.Replace(c, `trap "$p" TERM`, `test "$p" = TERM`, 1))
			if evals > without+2 { // +2: the sentinel, in each reading of the command
				t.Errorf("%d full evaluations, %d without the trap; the amplified trap body was read", evals, without)
			}
			t.Logf("%d full evaluations, %d without the trap", evals, without)
			if tc.premium && (r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, amplifiedRuleID)) {
				t.Errorf("decided %s %v; want BLOCK by %s", r.Decision, r.TriggeredRules, amplifiedRuleID)
			}
			if !tc.premium && slices.Contains(r.TriggeredRules, amplifiedRuleID) {
				t.Errorf("the rule is not in this build, but it is named: %v", r.TriggeredRules)
			}
		})
	}
}

// Control: a short built body is under the bound and is still read.
func TestTrapBody_ShortBuiltBodyStillRead_5547(t *testing.T) {
	skipWithoutDryRun(t)
	r := trapDecider(t)(`p=$(for i in 1 2; do echo ` + trapQuoted(attackBody) + `; done); trap "$p" TERM`)
	if r.Decision != DecisionBlock {
		t.Errorf("decided %v %v; want BLOCK from the body", r.Decision, r.TriggeredRules)
	}
}
