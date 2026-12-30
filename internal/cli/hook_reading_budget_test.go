package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// readingTriggerPad is one statement per reading layer that did not stop
// after an as-written BLOCK before #5397: each makes its layer evaluate a
// rewritten text. Kept in step by hand with readingCosts in
// internal/policy/reading_cost_fitness_test.go, which checks each trigger
// against its layer. The LiteralDollar and DryRun layers already stopped
// after a BLOCK, so their triggers are left out, and so is the zsh trigger:
// it makes the whole text one bash cannot parse, which hides the parse-based
// layers' cost.
var readingTriggerPad = strings.Join([]string{
	"ls /tmp 2>/dev/null",
	`echo $'a\0b'`,
	"ls ~+/x",
	"ls /private/var/log",
	`"ls" /tmp`,
	`ls "-la" /tmp`,
	"ls /tmp/X.LOG",
	"/bin/ls /tmp",
}, "\n")

// TestHookBudget_BlockPaddedWithReadingTriggers_5397: a command that BLOCKs
// on its first statement still BLOCKs under Codex's budget, however many
// statements below it trip the reading layers. Before #5397 ten layers kept
// evaluating their rewritten text after the as-written text had BLOCKed, so
// each trigger doubled the full evaluations (272 for one copy of the pad),
// and at 1,705 bytes the analysis outlasted Codex's 8.5 s budget: the hook
// answered with the fail-safe's AUDIT (exit 0, the tool runs). Here the pad
// is repeated to about 7 KB, which on main takes well past the budget.
func TestHookBudget_BlockPaddedWithReadingTriggers_5397(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the agentshield binary")
	}
	cmd := "rm -rf /\n" + strings.Repeat(readingTriggerPad+"\n", 50)
	bin := buildAgentshield(t)
	payload := claudeShaped(t, "PreToolUse", "Bash", routingCmd(cmd), map[string]interface{}{"turn_id": "turn-1"})
	home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
	code, _, stderr, took := runAgentshield(t, bin, home, payload)
	e := oneEvent(t, configDir)
	t.Logf("%d-byte command: exit %d after %s, decision %s %v", len(cmd), code, took, e.Decision, e.TriggeredRules)
	if code != 2 || e.Decision != "BLOCK" {
		t.Fatalf("exit %d, decision %s %v; want Codex's BLOCK (exit 2) decided by rule. stderr:\n%s", code, e.Decision, e.TriggeredRules, stderr)
	}
	for _, id := range e.TriggeredRules {
		if id == evalErrorRuleID {
			t.Fatalf("decided by %s, the budget's fail-safe: the analysis outlasted Codex's budget", evalErrorRuleID)
		}
	}
	if len(budgetNotes(e.Notes)) != 0 || strings.Contains(e.Error, analyzer.NoteAnalysisBudgetExceeded) {
		t.Fatalf("the event carries the budget note %v: the analysis outlasted Codex's budget", noteKinds(e.Notes))
	}
}

// TestHookBudget_ReadingOnlyBlockPadded_ADR005: a command that only a reading
// BLOCKs, padded with statements that trip the other layers, still BLOCKs
// under Codex's budget. The evasion is the literal-$ path word (#5093), read
// by the outermost nested layer, so the unbounded tree evaluated the whole
// as-written subtree (258 full evaluations for one copy of the pad) before
// the reading that BLOCKs. ADR-005 bounds each path to two rewrites plus the
// all-rewrites path: 39. Here the pad is repeated to about 4 KB, which on
// main outlasts the budget and is answered with the fail-safe's AUDIT.
//
// Codex's 8.5 s is held only on the nightly's quiet host (make test-perf): on
// a runner busy with three other Shield jobs the same code took 8.6 s and
// failed two unrelated PRs (#5414). On a PR the budget is 60 s, which still
// proves the reading BLOCKs; its cost is held there by the count of full
// evaluations (internal/policy TestReadingCost_*).
func TestHookBudget_ReadingOnlyBlockPadded_ADR005(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the agentshield binary")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the literal-$ path word is a POSIX path")
	}
	timed, bin := os.Getenv(hookPerfBudgetEnv) != "", ""
	if timed { // before HOME moves: the build would fill the throwaway one
		bin = buildAgentshield(t)
	}
	home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
	cmd := "cat '" + home + "/q1$x/../.ku" + "be/config'" + strings.Repeat("\n"+readingTriggerPad, 35)
	payload := claudeShaped(t, "PreToolUse", "Bash", routingCmd(cmd), map[string]interface{}{"turn_id": "turn-1"})
	var code int
	var stderr string
	var took time.Duration
	if timed {
		code, _, stderr, took = runAgentshield(t, bin, home, payload)
	} else {
		start := time.Now()
		code, _, stderr = runHookChild(t, home, payload, budgetEnv("60s", "")...)
		took = time.Since(start)
	}
	e := oneEvent(t, configDir)
	t.Logf("%d-byte command: exit %d after %s, decision %s %v", len(cmd), code, took, e.Decision, e.TriggeredRules)
	if code != 2 || e.Decision != "BLOCK" {
		t.Fatalf("exit %d, decision %s %v; want Codex's BLOCK (exit 2) decided by the reading. stderr:\n%s", code, e.Decision, e.TriggeredRules, stderr)
	}
	for _, id := range e.TriggeredRules {
		if id == evalErrorRuleID {
			t.Fatalf("decided by %s, the budget's fail-safe: the analysis outlasted Codex's budget", evalErrorRuleID)
		}
	}
	if len(budgetNotes(e.Notes)) != 0 || strings.Contains(e.Error, analyzer.NoteAnalysisBudgetExceeded) {
		t.Fatalf("the event carries the budget note %v: the analysis outlasted Codex's budget", noteKinds(e.Notes))
	}
}

// TestHookBudget_DryRunAmplified_ADR006: a 154-byte command whose brace loop
// makes the dry run build 32 KB of distinct shell input is decided by
// ts-block-dry-run-amplified-shell-input (a premium rule, installed here as a
// disk pack) before the 32 KB is read. On main the dry run read all of it:
// 20 s of analysis, and the hook budget answered Codex with the fail-safe's
// AUDIT (#5410).
func TestHookBudget_DryRunAmplified_ADR006(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the agentshield binary")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the brace loop is POSIX shell")
	}
	ossbuild.SkipPremiumSized(t) // the amplification rule is premium
	bin := buildAgentshield(t)
	home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
	pack, err := os.ReadFile(filepath.Join("..", "..", "packs", "premium", "terminal-safety-advanced.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "packs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "packs", "terminal-safety-advanced.yaml"), pack, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := "for i in {1..300}; do echo \"ls /tmp/d$i 2>/dev/null; echo \\$'a\\\\0b$i'; ls ~+/x$i; \\\"ls\\\" /tmp/$i; ls \\\"-la\\\" /tmp/X$i.LOG; /bin/ls /tmp/$i\"; done | $SHELL"
	payload := claudeShaped(t, "PreToolUse", "Bash", routingCmd(cmd), map[string]interface{}{"turn_id": "turn-1"})
	code, _, stderr, took := runAgentshield(t, bin, home, payload)
	e := oneEvent(t, configDir)
	t.Logf("%d-byte command: exit %d after %s, decision %s %v", len(cmd), code, took, e.Decision, e.TriggeredRules)
	if code != 2 || e.Decision != "BLOCK" {
		t.Fatalf("exit %d, decision %s %v; want Codex's BLOCK (exit 2) by the amplification rule. stderr:\n%s", code, e.Decision, e.TriggeredRules, stderr)
	}
	found := false
	for _, id := range e.TriggeredRules {
		found = found || id == "ts-block-dry-run-amplified-shell-input"
		if id == evalErrorRuleID {
			t.Fatalf("decided by %s, the budget's fail-safe", evalErrorRuleID)
		}
	}
	if !found {
		t.Fatalf("rules %v; want ts-block-dry-run-amplified-shell-input", e.TriggeredRules)
	}
}
