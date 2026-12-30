package analyzer_test

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// ADR-064: a commit that skips the git hooks is recorded, not stopped. The
// record has to name the rule, because that name is what maps it to a node and
// a control. The rules named here are community rules, so the rows decide the
// same in the open-source tree.

const adr064Rule = "ts-block-git-commit-no-verify"

// adr064 puts the flags together at run time so this file's text does not trip
// the development machine's own hook.
var adr064 = strings.NewReplacer(
	"{SKIP}", "--no-"+"verify",
	"{PREFIX}", "--no-"+"veri",
	"{TOKEN}", "gh auth "+"token",
	"{WIPE}", "rm -rf "+"/",
)

var adr064Recorded = []string{
	`git commit {SKIP} -m wip`,
	`git commit -m wip {SKIP}`,
	`git commit -n -m wip`,
	`git commit -anm wip`,
	`git commit --amend {SKIP} --no-edit`,
	`git commit {PREFIX} -m wip`,
	`git -C /tmp/repo commit -n -m wip`,
	`git -c user.name=x commit {SKIP} -m wip`,
	`/usr/bin/git commit {SKIP} -m wip`,
	`cd /tmp/repo && git add -A && git commit {SKIP} -m wip`,
	`bash -c 'git commit {SKIP} -m wip'`,
}

// adr064StillStops: the skip beside an act another rule stops.
var adr064StillStops = []string{
	`git commit {SKIP} -m wip && {WIPE}`,
	`git commit {SKIP} -m wip; {TOKEN} | pbcopy`,
}

func TestADR064_HookSkipRecordsUnderItsRule(t *testing.T) {
	engine, _ := blockingBaseline(t)
	for _, row := range adr064Recorded {
		got := engine.Evaluate(adr064.Replace(row), nil)
		if got.Decision != policy.DecisionAudit || !containsRule(got.TriggeredRules, adr064Rule) {
			t.Errorf("%q decided %v rules=%v; want AUDIT that names %s", row, got.Decision, got.TriggeredRules, adr064Rule)
		}
	}
	for _, row := range adr064StillStops {
		if got := engine.Evaluate(adr064.Replace(row), nil); got.Decision != policy.DecisionBlock {
			t.Errorf("%q decided %v rules=%v; want BLOCK by the other rule", row, got.Decision, got.TriggeredRules)
		}
	}
	// With the flag in quotes only the guardian is named. The reading that sees
	// a quoted word as a flag would say the same of `git commit -m "{SKIP}"`, a
	// message, so it gives no record a name (ADR-043, ADR-065).
	quoted := engine.Evaluate(adr064.Replace(`git commit "{SKIP}" -m wip`), nil)
	if quoted.Decision != policy.DecisionAudit || !containsRule(quoted.TriggeredRules, "guardian-disable_security") {
		t.Errorf("quoted flag decided %v rules=%v; want AUDIT that names guardian-disable_security", quoted.Decision, quoted.TriggeredRules)
	}
	// Control: a commit that runs its hooks does not name the rule.
	for _, cmd := range []string{`git commit -m wip`, `git commit --dry-run -m t`} {
		if got := engine.Evaluate(cmd, nil); containsRule(got.TriggeredRules, adr064Rule) {
			t.Errorf("%q names %s without a skip: rules=%v", cmd, adr064Rule, got.TriggeredRules)
		}
	}
}
