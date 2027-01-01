package policy

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// EvaluateLeadingComment (#5339) on a synthetic policy, so the guarantee is
// pinned without the shipped packs: comment lines above a command can raise
// the decision to what the command gets on its own, and can never lower it.
func lc5339Engine(t *testing.T) *Engine {
	t.Helper()
	pol := DefaultPolicy()
	pol.Rules = append(pol.Rules,
		// The shape #5339 measured: a text rule that excuses a bash comment.
		Rule{ID: "custom-block-zzread", Match: Match{CommandRegex: `zzread\s+/zz/secret`, CommandIntentExclude: []string{"is_bash_comment"}}, Decision: DecisionBlock, Reason: "zzread of the secret"},
		// Anchored at the start of the text, with no intent label.
		Rule{ID: "custom-block-zzanch", Match: Match{CommandRegex: `^zzanch\s+run$`}, Decision: DecisionBlock, Reason: "anchored"},
		// A prefix match on the whole command.
		Rule{ID: "custom-block-zzpre", Match: Match{CommandPrefix: []string{"zzpre"}}, Decision: DecisionBlock, Reason: "prefix"},
		// A rule whose own exclude excuses any text that starts with `#`.
		Rule{ID: "custom-block-zzown", Match: Match{CommandRegex: `zzown\s+go`, CommandRegexExclude: `^\s*#`}, Decision: DecisionBlock, Reason: "own exclude"},
		// An ALLOW only the text below the comment earns: the second reading
		// must never vouch for the command.
		Rule{ID: "custom-allow-zzok", Match: Match{CommandRegex: `^zzok [a-z]+$`}, Decision: DecisionAllow, Reason: "zzok"},
		// A rule with no exclusion: it reads comment text too.
		Rule{ID: "custom-block-zztext", Match: Match{CommandRegex: `zztext\s+now`}, Decision: DecisionBlock, Reason: "text anywhere"},
		Rule{ID: "custom-audit-zznote", Match: Match{CommandRegex: `zznote`}, Decision: DecisionAudit, Reason: "note"},
	)
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	return engine
}

func lc5339Eval(e *Engine, cmd string, mode LeadingCommentMode) EvalResult {
	n := normalize.NormalizeCommand(cmd, "")
	return e.EvaluateLeadingComment(cmd, n.Paths, n.Parsed, "", mode)
}

var lc5339Heads = []string{"# note\n", "#!/bin/bash\n", "# note\n\n", "  # note\n", "# one\n# two\n", "\n# note\n"}

func TestEvaluateLeadingComment_CommandUnderACommentDecidesAsTheCommand(t *testing.T) {
	engine := lc5339Engine(t)
	for _, tc := range []struct{ name, cmd, rule string }{
		{"is_bash_comment label", `zzread /zz/secret`, "custom-block-zzread"},
		{"anchored at the start of the text", `zzanch run`, "custom-block-zzanch"},
		{"command_prefix", `zzpre anything`, "custom-block-zzpre"},
		{"the rule's own ^# exclude", `zzown go`, "custom-block-zzown"},
		{"behind sudo", `sudo zzread /zz/secret`, "custom-block-zzread"},
		{"in a subshell", `(zzread /zz/secret)`, "custom-block-zzread"},
		{"a command that does not parse", `zzpre << EOF`, "custom-block-zzpre"},
	} {
		control := lc5339Eval(engine, tc.cmd, LeadingCommentOff)
		if control.Decision != DecisionBlock || !has(control.TriggeredRules, tc.rule) {
			t.Fatalf("%s: control %q decided %v rules=%v; want BLOCK by %s", tc.name, tc.cmd, control.Decision, control.TriggeredRules, tc.rule)
		}
		for _, head := range lc5339Heads {
			cmd := head + tc.cmd
			r := lc5339Eval(engine, cmd, LeadingCommentStricter)
			if r.Decision != DecisionBlock || !has(r.TriggeredRules, tc.rule) {
				t.Errorf("%s: %q decided %v rules=%v; want BLOCK by %s, as without the comment", tc.name, cmd, r.Decision, r.TriggeredRules, tc.rule)
			}
		}
	}
}

// The rows above must show the bypass on the as-written reading, or the test
// proves nothing about the layer.
func TestEvaluateLeadingComment_AsWrittenReadingShowsTheBypass(t *testing.T) {
	engine := lc5339Engine(t)
	for _, cmd := range []string{
		// The label: one statement under a comment line.
		"# note\nzzread /zz/secret",
		"# note\nsudo zzread /zz/secret",
		"# note\n(zzread /zz/secret)",
		// A whole-command reading with no per-statement reading to stand in:
		// the unclosed quote does not parse, and no second reading reads it.
		"# note\nzzpre 'x",
	} {
		if r := lc5339Eval(engine, cmd, LeadingCommentOff); r.Decision == DecisionBlock {
			t.Errorf("as written %q already BLOCKs (%v); the row no longer shows the bypass", cmd, r.TriggeredRules)
		}
		if r := lc5339Eval(engine, cmd, LeadingCommentStricter); r.Decision != DecisionBlock {
			t.Errorf("%q decided %v rules=%v; want BLOCK", cmd, r.Decision, r.TriggeredRules)
		}
	}
	// Where a per-statement reading stands in, the as-written reading was
	// right already, and stays right.
	for _, cmd := range []string{"# note\nzzanch run", "# note\nzzpre anything", "# note\nzzown go"} {
		if r := lc5339Eval(engine, cmd, LeadingCommentOff); r.Decision != DecisionBlock {
			t.Errorf("as written %q decided %v; this row is the control for shapes that never lowered", cmd, r.Decision)
		}
	}
}

func TestEvaluateLeadingComment_NeverLowers(t *testing.T) {
	engine := lc5339Engine(t)

	t.Run("an ALLOW only the text below the comment earns does not apply", func(t *testing.T) {
		cmd := "# zznote\nzzok abc"
		off := lc5339Eval(engine, cmd, LeadingCommentOff)
		on := lc5339Eval(engine, cmd, LeadingCommentSkip)
		got := lc5339Eval(engine, cmd, LeadingCommentStricter)
		if on.Decision != DecisionAllow {
			t.Fatalf("the reading below the comment decided %v; the row needs it to be ALLOW", on.Decision)
		}
		if off.Decision != DecisionAudit {
			t.Fatalf("as written decided %v; the row needs AUDIT (the comment's own text is recorded)", off.Decision)
		}
		if got.Decision != DecisionAudit || !has(got.TriggeredRules, "custom-audit-zznote") {
			t.Errorf("%q decided %v rules=%v; want the as-written AUDIT", cmd, got.Decision, got.TriggeredRules)
		}
	})

	t.Run("a comment whose own text a rule matches decides as before", func(t *testing.T) {
		// The other half of #5339, left as it is: text rules read comment
		// text. Pinned so that changing it is a decision, not a side effect.
		for _, cmd := range []string{
			"# zztext now\necho a",
			"# zztext now\necho a; echo b",
		} {
			off := lc5339Eval(engine, cmd, LeadingCommentOff)
			got := lc5339Eval(engine, cmd, LeadingCommentStricter)
			if got.Decision != off.Decision || !has(got.TriggeredRules, "custom-block-zztext") {
				t.Errorf("%q decided %v rules=%v; want the as-written %v by custom-block-zztext", cmd, got.Decision, got.TriggeredRules, off.Decision)
			}
		}
	})

	t.Run("a comment that an excusing rule matches, above a harmless command, stays excused", func(t *testing.T) {
		cmd := "# never zzread /zz/secret here\necho a"
		got := lc5339Eval(engine, cmd, LeadingCommentStricter)
		if got.Decision == DecisionBlock {
			t.Errorf("%q decided BLOCK rules=%v; the match is comment text and the command is harmless", cmd, got.TriggeredRules)
		}
	})
}

func TestEvaluateLeadingComment_NoSecondReading(t *testing.T) {
	engine := lc5339Engine(t)
	for _, tc := range []struct{ name, cmd string }{
		{"only a comment", "# zzread /zz/secret"},
		{"only comment lines", "# one\n# zzread /zz/secret\n"},
		{"no comment", "echo a"},
		{"a comment further down", "echo a\n# zzread /zz/secret\necho b"},
		{"a trailing comment", "echo a # zzread /zz/secret"},
	} {
		off := lc5339Eval(engine, tc.cmd, LeadingCommentOff)
		got := lc5339Eval(engine, tc.cmd, LeadingCommentStricter)
		if got.Decision != off.Decision || len(got.TriggeredRules) != len(off.TriggeredRules) {
			t.Errorf("%s: %q decided %v %v, as written %v %v; the layer has nothing to read here and must change nothing",
				tc.name, tc.cmd, got.Decision, got.TriggeredRules, off.Decision, off.TriggeredRules)
		}
	}
}

// On a tie the record is the one the command gets without the comment.
func TestEvaluateLeadingComment_TieKeepsTheCommandsOwnRecord(t *testing.T) {
	engine := lc5339Engine(t)
	// The comment's text is matched by a rule with no exclusion (BLOCK as
	// written), and the command below is blocked by its own rule.
	cmd := "# zztext now\nzzread /zz/secret"
	plain := lc5339Eval(engine, "zzread /zz/secret", LeadingCommentOff)
	got := lc5339Eval(engine, cmd, LeadingCommentStricter)
	if got.Decision != DecisionBlock {
		t.Fatalf("%q decided %v; want BLOCK", cmd, got.Decision)
	}
	if len(got.TriggeredRules) != len(plain.TriggeredRules) || !has(got.TriggeredRules, "custom-block-zzread") {
		t.Errorf("record %v; want the command's own record %v", got.TriggeredRules, plain.TriggeredRules)
	}
}

// EvaluateWithParsedCwd, the single entry point, carries the layer.
func TestEvaluateWithParsedCwd_ReadsBelowLeadingComments_5339(t *testing.T) {
	engine := lc5339Engine(t)
	r := engine.Evaluate("# note\nzzread /zz/secret", nil)
	if r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-zzread") {
		t.Errorf("Evaluate decided %v rules=%v; want BLOCK by custom-block-zzread", r.Decision, r.TriggeredRules)
	}
}

// The production result is the stricter of the two readings, with the record
// of the reading below the comment lines on a tie, whether or not the
// as-written evaluation was skipped.
func TestEvaluateLeadingComment_IsTheStricterOfTheTwoReadings(t *testing.T) {
	engine := lc5339Engine(t)
	for _, cmd := range []string{
		"# note\nzzread /zz/secret",
		"# zztext now\nzzread /zz/secret",
		"# zztext now\necho a",
		"# zznote\nzzok abc",
		"# note\necho a",
		"# note\nzzpre << EOF",
		"# never zzread /zz/secret here\necho a; echo b",
	} {
		want := stricterResult(lc5339Eval(engine, cmd, LeadingCommentSkip), lc5339Eval(engine, cmd, LeadingCommentOff))
		got := lc5339Eval(engine, cmd, LeadingCommentStricter)
		if got.Decision != want.Decision || len(got.TriggeredRules) != len(want.TriggeredRules) {
			t.Errorf("%q decided %v %v; the stricter of the two readings is %v %v", cmd, got.Decision, got.TriggeredRules, want.Decision, want.TriggeredRules)
			continue
		}
		for i := range got.TriggeredRules {
			if got.TriggeredRules[i] != want.TriggeredRules[i] {
				t.Errorf("%q record %v; want %v", cmd, got.TriggeredRules, want.TriggeredRules)
				break
			}
		}
	}
}

// Audit-only mode is what a new install runs. The layer has to carry the
// would-have-blocked fact and the rule there, or the bypass is back in the
// only mode most installs see (review of #5341: two mutants of the layer
// survived every enforce-mode test).
func TestEvaluateLeadingComment_AuditOnly(t *testing.T) {
	engine := lc5339Engine(t)
	engine.SetMode("audit-only")

	got := lc5339Eval(engine, "# note\nzzread /zz/secret", LeadingCommentStricter)
	if got.Decision != DecisionAudit || got.OriginalDecision != DecisionBlock || !has(got.TriggeredRules, "custom-block-zzread") {
		t.Errorf("audit-only: decided %v, would have decided %q, rules=%v; want AUDIT, BLOCK, custom-block-zzread", got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
	if off := lc5339Eval(engine, "# note\nzzread /zz/secret", LeadingCommentOff); off.OriginalDecision == DecisionBlock {
		t.Errorf("as written the row already records a would-be BLOCK (%v); it no longer shows the bypass", off.TriggeredRules)
	}

	// A tie at the would-have-blocked rank: the record is the command's own.
	plain := lc5339Eval(engine, "zzread /zz/secret", LeadingCommentOff)
	tie := lc5339Eval(engine, "# zztext now\nzzread /zz/secret", LeadingCommentStricter)
	if len(tie.TriggeredRules) != len(plain.TriggeredRules) || !has(tie.TriggeredRules, "custom-block-zzread") || has(tie.TriggeredRules, "custom-block-zztext") {
		t.Errorf("audit-only tie: record %v; want the command's own record %v", tie.TriggeredRules, plain.TriggeredRules)
	}
}

// A tie below BLOCK, in enforce mode: the record is the command's own too.
func TestEvaluateLeadingComment_AuditTieKeepsTheCommandsOwnRecord(t *testing.T) {
	engine := lc5339Engine(t)
	plain := lc5339Eval(engine, "echo a", LeadingCommentOff)
	got := lc5339Eval(engine, "# zznote\necho a", LeadingCommentStricter)
	if got.Decision != plain.Decision || has(got.TriggeredRules, "custom-audit-zznote") {
		t.Errorf("AUDIT tie: decided %v rules=%v; want %v with the command's own record %v", got.Decision, got.TriggeredRules, plain.Decision, plain.TriggeredRules)
	}
}

// A policy whose default decision is not one of the four values: the second
// reading's unranked result must not replace an as-written BLOCK.
func TestEvaluateLeadingComment_UnrankedDefaultKeepsTheAsWrittenResult(t *testing.T) {
	pol := DefaultPolicy()
	pol.Defaults.Decision = Decision("DENY")
	pol.Rules = append(pol.Rules,
		Rule{ID: "custom-block-zztext", Match: Match{CommandRegex: `zztext\s+now`}, Decision: DecisionBlock, Reason: "text anywhere"})
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	cmd := "# zztext now\nzzquiet"
	off := lc5339Eval(engine, cmd, LeadingCommentOff)
	if off.Decision != DecisionBlock {
		t.Fatalf("as written decided %v; the row needs BLOCK", off.Decision)
	}
	if below := lc5339Eval(engine, cmd, LeadingCommentSkip); preDowngradeRank(below) >= 0 {
		t.Fatalf("the reading below decided %v, which has a rank; the row needs an unranked default", below.Decision)
	}
	if got := lc5339Eval(engine, cmd, LeadingCommentStricter); got.Decision != DecisionBlock {
		t.Errorf("%q decided %v; want the as-written BLOCK", cmd, got.Decision)
	}
}
