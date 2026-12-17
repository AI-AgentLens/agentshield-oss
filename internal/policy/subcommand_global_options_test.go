package policy

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// #5297: a value-taking global option written before the subcommand
// (`kubectl -n prod delete namespace prod`) shifted the subcommand one slot
// right, so every rule keyed on `subcommand:` missed it — git had #4623's
// reading, the other subcommand programs had none. These tests use custom
// rules, so they hold with or without the shipped packs.

// globalOptionTestSubcommand is the subcommand each custom rule keys on.
const globalOptionTestSubcommand = "zz5297sub"

func globalOptionEngine(t *testing.T, extra ...Rule) *Engine {
	t.Helper()
	pol := DefaultPolicy()
	for _, prog := range shellparse.SubcommandGlobalOptionPrograms() {
		pol.Rules = append(pol.Rules, Rule{
			ID: "custom-block-" + prog + "-zz5297",
			Match: Match{Structural: &StructuralMatch{
				Executable: []string{prog}, SubCommand: globalOptionTestSubcommand,
			}},
			Decision: DecisionBlock, Reason: "test",
		})
	}
	pol.Rules = append(pol.Rules, extra...)
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	return engine
}

// TestEvaluateQuotedFlags_SubcommandGlobalOptionEveryTableEntry: for every
// program in the table and every option in its entry, `prog OPT value SUB`
// decides as `prog SUB` does (BLOCK by the program's custom rule), and only
// through the reading: as written it does not BLOCK.
func TestEvaluateQuotedFlags_SubcommandGlobalOptionEveryTableEntry(t *testing.T) {
	engine := globalOptionEngine(t)
	rows := 0
	for _, prog := range shellparse.SubcommandGlobalOptionPrograms() {
		rule := "custom-block-" + prog + "-zz5297"
		bare := prog + " " + globalOptionTestSubcommand + " target"
		if r := engine.EvaluateQuotedFlags(bare, nil, nil, "", QuotedFlagsOff); r.Decision != DecisionBlock {
			t.Fatalf("control: %q decided %v as written; want BLOCK", bare, r.Decision)
		}
		for _, opt := range shellparse.SubcommandGlobalOptions(prog) {
			cmd := prog + " " + opt + " v5297 " + globalOptionTestSubcommand + " target"
			rows++
			if r := engine.EvaluateQuotedFlags(cmd, nil, nil, "", QuotedFlagsOff); r.Decision == DecisionBlock {
				t.Errorf("control: %q already BLOCKs as written (%v); the row shows no bypass", cmd, r.TriggeredRules)
				continue
			}
			if r := engine.Evaluate(cmd, nil); r.Decision != DecisionBlock || !has(r.TriggeredRules, rule) {
				t.Errorf("%q decided %v rules=%v; want BLOCK by %s", cmd, r.Decision, r.TriggeredRules, rule)
			}
		}
	}
	if rows < 150 {
		t.Fatalf("only %d option rows; the table shrank or the helper broke", rows)
	}
}

// TestEvaluateQuotedFlags_SubcommandGlobalOptionsReadingOnlyRaises: the
// reading is a second evaluation kept only when strictly more restrictive.
func TestEvaluateQuotedFlags_SubcommandGlobalOptionsReadingOnlyRaises(t *testing.T) {
	engine := globalOptionEngine(t,
		Rule{ID: "custom-allow-kubectl-get", Match: Match{CommandRegex: `^kubectl\s+get\b`}, Decision: DecisionAllow, Reason: "read-only"},
		Rule{ID: "custom-block-kubectl-n-literal", Match: Match{CommandRegex: `^kubectl\s+-n\s+blocked-ns\b`}, Decision: DecisionBlock, Reason: "as-written only"},
	)
	eval := func(cmd string, mode QuotedFlagsMode) EvalResult {
		return engine.EvaluateQuotedFlags(cmd, nil, nil, "", mode)
	}

	t.Run("the cut reading's ALLOW is not taken", func(t *testing.T) {
		if r := eval(`kubectl get pods`, QuotedFlagsOff); r.Decision != DecisionAllow {
			t.Fatalf("control: the cut form decided %v; want ALLOW", r.Decision)
		}
		cmd := `kubectl -n prod get pods`
		asWritten := eval(cmd, QuotedFlagsOff)
		r := eval(cmd, QuotedFlagsStricter)
		if r.Decision != asWritten.Decision || has(r.TriggeredRules, "custom-allow-kubectl-get") {
			t.Errorf("%q: as written %v, with the reading %v rules=%v; the reading must not lower", cmd, asWritten.Decision, r.Decision, r.TriggeredRules)
		}
	})

	t.Run("a BLOCK only the as-written text earns is kept", func(t *testing.T) {
		cmd := `kubectl -n blocked-ns get pods`
		if r := eval(cmd, QuotedFlagsStricter); r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-kubectl-n-literal") {
			t.Errorf("%q decided %v rules=%v; want the as-written BLOCK", cmd, r.Decision, r.TriggeredRules)
		}
	})

	t.Run("a tie keeps the as-written record", func(t *testing.T) {
		cmd := `kubectl -n blocked-ns zz5297sub x`
		r := eval(cmd, QuotedFlagsStricter)
		if r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-kubectl-n-literal") || has(r.TriggeredRules, "custom-block-kubectl-zz5297") {
			t.Errorf("%q decided %v rules=%v; want the as-written record at a tie", cmd, r.Decision, r.TriggeredRules)
		}
	})
}

// TestEvaluateQuotedFlags_GitReadingKeptWhenBothKindsAreCut: a command with
// both a git option and another program's option gets main's git reading as
// well as the combined one. A rule that only the git-only text matches (the
// kubectl option is still in it) must still BLOCK; evaluating the combined
// reading alone would lose it.
func TestEvaluateQuotedFlags_GitReadingKeptWhenBothKindsAreCut(t *testing.T) {
	engine := globalOptionEngine(t, Rule{
		ID:       "custom-block-git-commit-then-kubectl-n",
		Match:    Match{CommandRegex: `^git commit -n && kubectl -n `},
		Decision: DecisionBlock, Reason: "matches the git-only reading alone",
	})
	cmd := `git -C /r commit -n && kubectl -n x get pods`
	all, gitOnly := shellparse.StripSubcommandGlobalOptions(cmd)
	if gitOnly == "" || all == "" || all == gitOnly {
		t.Fatalf("control: readings (%q, %q) are not the two-kinds case", all, gitOnly)
	}
	if r := engine.EvaluateQuotedFlags(cmd, nil, nil, "", QuotedFlagsOff); r.Decision == DecisionBlock {
		t.Fatalf("control: %q BLOCKs as written (%v)", cmd, r.TriggeredRules)
	}
	if r := engine.EvaluateQuotedFlags(all, nil, nil, "", QuotedFlagsOff); r.Decision == DecisionBlock {
		t.Fatalf("control: the combined reading %q BLOCKs on its own (%v)", all, r.TriggeredRules)
	}
	r := engine.Evaluate(cmd, nil)
	if r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-git-commit-then-kubectl-n") {
		t.Errorf("%q decided %v rules=%v; want main's git reading kept (BLOCK)", cmd, r.Decision, r.TriggeredRules)
	}

	// And the combined reading is evaluated too: a kubectl rule that needs the
	// kubectl option cut fires on the same line.
	cmd2 := `git -C /r status && kubectl -n x zz5297sub y`
	if r := engine.Evaluate(cmd2, nil); r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-kubectl-zz5297") {
		t.Errorf("%q decided %v rules=%v; want BLOCK by custom-block-kubectl-zz5297", cmd2, r.Decision, r.TriggeredRules)
	}
}

// TestEvaluateQuotedFlags_SubcommandGlobalOptionsRegexOnlyPath: the reading is
// text, so the regex-only fallback engine (no analyzer registry) gets it too.
func TestEvaluateQuotedFlags_SubcommandGlobalOptionsRegexOnlyPath(t *testing.T) {
	pol := DefaultPolicy()
	pol.Rules = append(pol.Rules, Rule{
		ID:       "custom-block-kubectl-delete-ns-regex",
		Match:    Match{CommandRegex: `^kubectl\s+delete\s+namespace\b`},
		Decision: DecisionBlock, Reason: "test",
	})
	engine, err := NewEngine(pol)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cmd := `kubectl --context staging delete namespace prod`
	if r := engine.EvaluateQuotedFlags(cmd, nil, nil, "", QuotedFlagsOff); r.Decision == DecisionBlock {
		t.Fatalf("control: %q BLOCKs as written", cmd)
	}
	if r := engine.Evaluate(cmd, nil); r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-kubectl-delete-ns-regex") {
		t.Errorf("regex-only engine: %q decided %v rules=%v; want BLOCK", cmd, r.Decision, r.TriggeredRules)
	}
}

// TestEvaluateQuotedFlags_SubcommandGlobalOptionsAuditOnly: in audit-only
// mode the reading's BLOCK arrives downgraded and is still ranked above the
// as-written AUDIT, so the record says it would have blocked.
func TestEvaluateQuotedFlags_SubcommandGlobalOptionsAuditOnly(t *testing.T) {
	engine := globalOptionEngine(t)
	engine.SetMode("audit-only")
	cmd := `docker -H tcp://h:2375 zz5297sub x`
	r := engine.Evaluate(cmd, nil)
	if r.Decision != DecisionAudit || r.OriginalDecision != DecisionBlock || !has(r.TriggeredRules, "custom-block-docker-zz5297") {
		t.Errorf("audit-only: %q decided %v (original %v) rules=%v; want AUDIT that would have blocked", cmd, r.Decision, r.OriginalDecision, r.TriggeredRules)
	}
}

// TestEvaluateQuotedFlags_SubcommandGlobalOptionsReadingGetsNoPaths: the cut
// reading drops the option that consumes a protected path, so evaluating it
// with the as-written argv paths read a designated consumer as a protected-path
// read. It runs without paths; the as-written evaluation keeps every path
// decision. Found by TestProtectedPathConsumer_ConsumerSlotIsRecordedNotBlocked
// and five sibling tests on the first cut of #5297.
func TestEvaluateQuotedFlags_SubcommandGlobalOptionsReadingGetsNoPaths(t *testing.T) {
	_, home := consumerEngine(t)
	engine := globalOptionEngine(t)
	kube := home + "/.kube/config-staging"

	cmd := "kubectl --kubeconfig ~/.kube/config-staging get pods"
	r := engine.EvaluateWithParsed(cmd, []string{kube}, nil)
	if r.Decision != DecisionAudit || !has(r.TriggeredRules, ProtectedPathConsumerRuleID) {
		t.Errorf("%q decided %v rules=%v; want the designated consumer's AUDIT (%s)", cmd, r.Decision, r.TriggeredRules, ProtectedPathConsumerRuleID)
	}

	// The subcommand rule still reads through the same option.
	cmd = "kubectl --kubeconfig ~/.kube/config-staging zz5297sub x"
	if r := engine.EvaluateWithParsed(cmd, []string{kube}, nil); r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-kubectl-zz5297") {
		t.Errorf("%q decided %v rules=%v; want BLOCK by custom-block-kubectl-zz5297", cmd, r.Decision, r.TriggeredRules)
	}

	// A protected path outside the consumer slot still BLOCKs, from the
	// as-written evaluation.
	key := home + "/.ssh/id_rsa"
	cmd = "kubectl -n prod cp ~/.ssh/id_rsa pod:/tmp/k"
	if r := engine.EvaluateWithParsed(cmd, []string{key}, nil); r.Decision != DecisionBlock {
		t.Errorf("%q decided %v rules=%v; want the as-written protected-path BLOCK", cmd, r.Decision, r.TriggeredRules)
	}
}
