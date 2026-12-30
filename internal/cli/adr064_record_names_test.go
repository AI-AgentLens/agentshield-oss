package cli

import (
	"slices"
	"testing"
)

// TestADR064_HookSkipRecord_WhichRowsNameTheRule states where the record of a
// commit that skips the git hooks names its rule, at the hook, per tool row.
//
// Every spelling whose skip a reading earns names the rule: a tie of two AUDIT
// readings keeps the names of both (ADR-065, #5633). The flag in quotes does
// not. The reading that sees a quoted word as a flag gives the same answer for
// a message (`git commit -m "--no-verify"`), so it gives no record a name
// (ADR-043). The last rows pin both.
func TestADR064_HookSkipRecord_WhichRowsNameTheRule(t *testing.T) {
	const rule = "ts-block-git-commit-no-verify"
	long := "--no-" + "verify"
	const guardian = "guardian-disable_security"

	for _, tc := range []struct {
		name  string
		tool  string
		cmd   string
		named bool
		other string // the rule the record names instead, when there is one
	}{
		{"Bash, long flag", "Bash", "git commit " + long + " -m wip", true, ""},
		{"Bash, short flag", "Bash", "git commit -n -m wip", true, ""},
		{"Bash, git -C", "Bash", "git -C /tmp/repo commit -n -m wip", true, ""},
		{"Monitor, short flag", "Monitor", "git commit -n -m wip", true, ""},
		{"PowerShell, short flag", "PowerShell", "git commit -n -m wip", true, ""},

		// Ties that dropped the name before ADR-065.
		{"Monitor, git -C", "Monitor", "git -C /tmp/repo commit -n -m wip", true, ""},
		{"PowerShell, git -C", "PowerShell", "git -C /tmp/repo commit -n -m wip", true, ""},
		{"Monitor, git -c", "Monitor", "git -c commit.gpgsign=false commit -n -m wip", true, ""},
		{"PowerShell, git -c", "PowerShell", "git -c commit.gpgsign=false commit -n -m wip", true, ""},

		// Not named: the word in quotes may be a message.
		{"Bash, long flag in quotes", "Bash", `git commit "` + long + `" -m wip`, false, guardian},
		{"Bash, short flag in quotes", "Bash", `git commit "-n" -m wip`, false, ""},
		{"Bash, a message that is the flag's text", "Bash", `git commit -m "` + long + `"`, false, guardian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := routingCmd(tc.cmd)
			if tc.tool == "Monitor" {
				input = monitorInput(tc.cmd)
			}
			home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
			code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", tc.tool, input, nil))
			events := routingEvents(t, configDir)
			if len(events) != 1 {
				t.Fatalf("events: %d, want one (stderr %s)", len(events), stderr)
			}
			e := events[0]
			if code != 0 || e.Decision != "AUDIT" {
				t.Fatalf("exit %d, %s %v; want AUDIT (exit 0): the skip is recorded, not stopped", code, e.Decision, e.TriggeredRules)
			}
			has := slices.Contains(e.TriggeredRules, rule)
			switch {
			case tc.named && !has:
				t.Errorf("record names %v, want %s", e.TriggeredRules, rule)
			case !tc.named && has:
				t.Errorf("record names %s (%v) for a word in quotes; if the message row stays unnamed, move this row to the named half", rule, e.TriggeredRules)
			case !tc.named && tc.other != "" && !slices.Contains(e.TriggeredRules, tc.other):
				t.Errorf("record names %v, pinned as %s; re-read ADR-065", e.TriggeredRules, tc.other)
			case !tc.named && tc.other == "" && len(e.TriggeredRules) != 0:
				t.Errorf("record names %v, pinned as no rule; re-read ADR-065", e.TriggeredRules)
			}
		})
	}
}
