package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// The raise shapes the #5302 Opus pass found on a4c644d6, through `agentshield
// check --shell-file` in audit-only mode on the shipped packs: the rule that
// only recorded under the BLOCK listed keeps nothing; the deciding id listed
// keeps it, leading the record. The texts are assembled (the Unicode one from
// Go escapes) and written to a file: the hook reads command text.
func TestEnforceRules5302_CheckRaisedOntoARecord(t *testing.T) {
	home := "$" + "HOME"
	for _, p := range []struct{ name, cmd, recorder, decider string }{
		{"ia1", `git commit -m "docs: explain /etc/` + `shadow permissions"; D=` + home + `; head -1 $D/.s` + `sh/known_hosts_backup/../config`,
			"sec-block-etc-" + "shadow", "protected-path-via-substitution"},
		{"p8", "D=" + home + "; c" + "at $D/.a" + "ws/credentials", "sec-audit-config-files", "protected-path-via-substitution"},
		{"u1", "echo hel" + "\U000e0041" + "lo; echo " + "\u0440" + "aste", "unicode-homoglyph-cyrillic", "unicode-tag-char"},
	} {
		t.Run(p.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "cmd.txt")
			if err := os.WriteFile(file, []byte(p.cmd+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			check := func(o erOpts) (int, policy.EvalResult) {
				inv := invokeAgentshield(t, erHome(t, o), []string{"agentshield", "check", "--format", "json", "--shell-file", file}, stdinDevNull, "")
				var r policy.EvalResult
				if err := json.Unmarshal([]byte(inv.stdout), &r); err != nil {
					t.Fatalf("check output: %v\n%s\nstderr: %s", err, inv.stdout, inv.stderr)
				}
				return inv.code, r
			}
			if _, enf := check(erOpts{enforceMode: true}); enf.Decision != policy.DecisionBlock || !containsStr(enf.TriggeredRules, p.recorder) || !containsStr(enf.TriggeredRules, p.decider) {
				t.Fatalf("setup: enforce mode %s %v; want BLOCK naming %s and %s", enf.Decision, enf.TriggeredRules, p.recorder, p.decider)
			}
			if code, r := check(erOpts{enforce: []string{p.recorder}}); code != 0 || r.Decision != policy.DecisionAudit || r.OriginalDecision != policy.DecisionBlock || containsStr(r.TriggeredRules, policy.EnforceRulesRuleID) {
				t.Errorf("%s listed: exit %d %s (original %q) %v; want AUDIT with original BLOCK", p.recorder, code, r.Decision, r.OriginalDecision, r.TriggeredRules)
			}
			code, r := check(erOpts{enforce: []string{p.decider}})
			if n := len(r.TriggeredRules); code != 2 || r.Decision != policy.DecisionBlock || n < 2 || r.TriggeredRules[0] != p.decider || r.TriggeredRules[n-1] != policy.EnforceRulesRuleID {
				t.Errorf("%s listed: exit %d %s %v; want BLOCK led by %s, the marker last", p.decider, code, r.Decision, r.TriggeredRules, p.decider)
			}
		})
	}
}

// Codex finding 1 on 022cd7a4, through the surfaces in enforce mode: an
// enforce_rules of the wrong shape never fails the policy load, so a BLOCK
// stays a BLOCK on `check` and the hook, and the file's other rules apply.
// Before the fix the load failed and the hook took its fail-safe path.
func TestEnforceRules5302_MalformedListKeepsEnforcing(t *testing.T) {
	for _, bad := range []string{
		"enforce_rules: " + erShellRule + "-typo\n",
		"enforce_rules:\n  " + erShellRule + ": true\n",
		// Explicit tags (Codex pass 2): a !!null mapping failed the load.
		"enforce_rules: !!null {typo: true}\n",
		"enforce_rules: !!str {typo: true}\n",
		"enforce_rules: !!null [x]\n",
		"zz5302_bad: &bad {typo: true}\nenforce_rules: *bad\n",
	} {
		home := erHome(t, erOpts{enforceMode: true})
		body := "version: \"0.1\"\n" + bad + "rules:\n  - id: " + erShellRule + "\n    match:\n      command_regex: '^zz5302-shell\\b'\n    decision: BLOCK\n    reason: zz5302\n"
		if err := os.WriteFile(filepath.Join(home, ".agentshield", "policy.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		inv := invokeAgentshield(t, home, []string{"agentshield", "check", "--shell", erShellCmd}, stdinDevNull, "")
		if inv.code != 2 || !strings.Contains(inv.stdout, erShellRule) || !strings.Contains(inv.stderr, "enforce_rules") && strings.Contains(bad, "true") {
			t.Errorf("%q: check exit %d\n%s%s; want 2, BLOCK by %s", bad, inv.code, inv.stdout, inv.stderr, erShellRule)
		}
		if got := erHookRun(t, home, erBash(erShellCmd)); got.code != 2 || got.decision != "BLOCK" || !containsStr(got.rules, erShellRule) {
			t.Errorf("%q: hook %+v; want exit 2, BLOCK by %s", bad, got, erShellRule)
		}
	}
}

// Codex finding 4 on 022cd7a4, KNOWN GAP pinned here: on a row with two
// lanes (Copilot CLI's native powershell tool reads POSIX, then PowerShell),
// when both lanes BLOCK with different rules and only the PowerShell rule is
// listed, enforce mode keeps the earlier lane's record (the POSIX rule) and
// audit-only keeps the lane whose BLOCK survived (route.Combine's audit-only
// tie rule): the kept record names the PowerShell rule and its taxonomy, not
// enforce mode's. The decision is the same (BLOCK); only the receipt
// differs. main's self-protection keep behaves the same way through the
// same tie rule. Closing it means route.Combine keeping enforce mode's pick
// and the surfaces appending the kept lane's marker to it, which changes
// what the self-protection keep records too: a decision for Gary, not this
// PR. This test fails when that changes, so the change is deliberate.
func TestEnforceRules5302_CopilotTwoLaneKeptRecord_KnownGap(t *testing.T) {
	text := erShellCmd + `; Remove-Item -Recurse -Force C:\`
	payload := copilotNativePayload(t, "zz5302", "powershell", shellArgs(text))
	enf := erHookRun(t, erHome(t, erOpts{enforceMode: true}), payload)
	if enf.code != 2 || len(enf.rules) == 0 || enf.rules[0] != erShellRule {
		t.Fatalf("setup: enforce mode %+v; want BLOCK with the POSIX lane's %s first", enf, erShellRule)
	}
	got := erHookRun(t, erHome(t, erOpts{enforce: []string{erPSRule}}), payload)
	if got.code != 2 || got.decision != "BLOCK" {
		t.Fatalf("audit-only, %s listed: %+v; want BLOCK", erPSRule, got)
	}
	// Today's receipt: the PowerShell lane's record, not enforce mode's.
	if got.rules[0] != erPSRule || containsStr(got.rules, erShellRule) {
		t.Errorf("the known gap changed: kept record %v; enforce mode's %v. If this was closed on purpose, assert the kept record is enforce mode's plus the marker and drop KnownGap from the name", got.rules, enf.rules)
	}
}
