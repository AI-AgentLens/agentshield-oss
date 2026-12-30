package analyzer_test

import (
	"runtime"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// raiseToBlock puts rules that ADR-021 moved to AUDIT back at BLOCK in this
// test's policy. For tests of the ENGINE that use a real rule as the probe (a
// position exclusion, a whole-command reading): a lost match shows as a
// lowered decision, and on a rule that only records there is nothing to lower.
func raiseToBlock(t *testing.T, pol *policy.Policy, ids ...string) {
	t.Helper()
	for _, id := range ids {
		raised := 0
		for i := range pol.Rules {
			if pol.Rules[i].ID == id {
				pol.Rules[i].Decision = policy.DecisionBlock
				raised++
			}
		}
		if raised == 0 {
			t.Fatalf("rule %s is not in the loaded packs", id)
		}
	}
}

// TestADR021RulesRecord pins the decision of ADR-021: these text rules record
// and do not stop, and each still names its own attack. The way back to BLOCK
// is a parsed match, not the text pattern.
func TestADR021RulesRecord(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // one of the rules is premium
	ids := []string{
		"sc-block-goflags-insecure-export",
		"ts-block-apparmor-disable",
		"ts-block-apparmor-parser-remove",
		"ts-block-cdpath-untrusted-injection",
		"ts-block-cgroup-release-agent-write",
		"ts-block-env-strip-shell-exec",
		"ts-block-func-body-exfil",
		"ts-block-home-redirect",
		"ts-block-home-redirect-inline",
		"ts-block-journalctl-exfil",
		"ts-block-memfd-create-generic",
		"ts-block-path-hijack-eval",
		"ts-block-path-hijack-export",
		"ts-block-path-hijack-inline",
		"ts-block-pgrep-security-tool-targeting",
		"ts-block-runtime-code-inject-export",
		"ts-block-runtime-code-inject-inline",
		"ts-block-script-quiet-record",
		"ts-block-shell-env-startup-export",
		"ts-block-shell-env-startup-inline",
		"ts-block-ssh-config-write",
		"ts-block-while-fork-bomb",
		"ts-block-xargs-indirect-exec",
	}
	byID := map[string]policy.Rule{}
	pol := loadTestPolicy(t)
	for _, r := range pol.Rules {
		byID[r.ID] = r
	}
	engine := newPipelineEngine(t)
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			r, ok := byID[id]
			if !ok {
				t.Fatal("not in the loaded packs")
			}
			if r.Decision != policy.DecisionAudit {
				t.Errorf("decides %s, want AUDIT (ADR-021)", r.Decision)
			}
			if r.Tests == nil || len(r.Tests.TP) == 0 {
				t.Fatal("no inline true positive")
			}
			// Any of them: on some, another rule BLOCKs and only it is named.
			for _, tp := range r.Tests.TP {
				for _, got := range engine.Evaluate(tp, nil).TriggeredRules {
					if got == id {
						return
					}
				}
			}
			t.Error("none of its inline true positives names it any more")
		})
	}
}

// TestADR021RespelledHitIsNamed: a hit only a respelled reading of the command
// finds (the program path, an option prefix, a splice inside `bash -c`) is
// recorded under the rule's name. It was a pinned gap (#4920) until an AUDIT tie
// kept the other reading's names too: ADR-034 for a text a shell runs, #5544 for
// a respelling.
func TestADR021RespelledHitIsNamed(t *testing.T) {
	engine := newPipelineEngine(t)
	for _, c := range []struct {
		cmd, rule string
		named     bool
	}{
		{"script -q /tmp/.keylog", "ts-block-script-quiet-record", true},
		{"/usr/bin/script -q /tmp/.keylog", "ts-block-script-quiet-record", true},
		{"env --ignore-environment sh -c 'id'", "ts-block-env-strip-shell-exec", true},
		{"env --ignore-env sh -c 'id'", "ts-block-env-strip-shell-exec", true},
		{`bash -c 'export PATH=/tmp/evil:$PATH'`, "ts-block-path-hijack-export", true},
		{`bash -c 'export PAT\H=/tmp/evil:$PATH'`, "ts-block-path-hijack-export", runtime.GOOS != "windows"}, // the dry run does not run there (#5364)
		// Not ADR-021's alone: a rule that was always an AUDIT does the same.
		{"script /tmp/session.log", "ts-audit-script-record", true},
		{"/usr/bin/script /tmp/session.log", "ts-audit-script-record", true},
	} {
		t.Run(c.cmd, func(t *testing.T) {
			r := engine.Evaluate(c.cmd, nil)
			if r.Decision != policy.DecisionAudit {
				t.Fatalf("decides %s, want AUDIT", r.Decision)
			}
			if got := slices.Contains(r.TriggeredRules, c.rule); got != c.named {
				t.Errorf("the record names %v; %s named = %v, want %v", r.TriggeredRules, c.rule, got, c.named)
			}
		})
	}
}
