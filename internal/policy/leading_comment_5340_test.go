package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/guardian"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// #5340: production skips the comment lines above a command, so the command
// decides exactly as it does with nothing above it. These tests pin that on
// the synthetic policy of the #5339 tests, through the entry point every
// surface uses.

func lc5340Same(t *testing.T, what string, got, want EvalResult) {
	t.Helper()
	if got.Decision != want.Decision || got.OriginalDecision != want.OriginalDecision ||
		!slices.Equal(got.TriggeredRules, want.TriggeredRules) || !slices.Equal(got.Reasons, want.Reasons) ||
		!slices.Equal(got.TaxonomyRefs, want.TaxonomyRefs) {
		t.Errorf("%s:\n  got  %v (would be %q) %v\n  want %v (would be %q) %v",
			what, got.Decision, got.OriginalDecision, got.TriggeredRules, want.Decision, want.OriginalDecision, want.TriggeredRules)
	}
}

var lc5340Commands = []string{
	`zzread /zz/secret`,           // blocked by a rule that excuses a bash comment
	`sudo zzread /zz/secret`,      //
	`(zzread /zz/secret)`,         //
	`zzanch run`,                  // blocked by a pattern anchored at the start of the text
	`zzpre anything`,              // blocked by command_prefix
	`zzpre << EOF`,                // the same, on a command that does not parse
	`zzown go`,                    // blocked by a rule whose own exclude is ^\s*#
	`zztext now`,                  // blocked by a rule with no exclusion
	`zzok abc`,                    // allowed by a rule anchored at both ends
	`echo a`,                      // nothing matches
	`echo a; echo b`,              //
	`echo a | wc -l`,              //
	`zznote`,                      // recorded
	`echo a && zzread /zz/secret`, // two statements, the second blocked
}

var lc5340Heads = []string{
	"# note\n",
	"#!/bin/bash\n",
	"# note\n\n",
	"  # note\n",
	"\t# one\n# two\n",
	"\n# note\n",
	// Comment text that rules match: it is skipped with the line.
	"# zztext now\n",
	"# never zzread /zz/secret here\n",
	"# zznote\n",
	"# zzok abc\n",
}

func TestLeadingCommentLinesAreSkipped_5340(t *testing.T) {
	for _, mode := range []string{"enforce", "audit-only"} {
		engine := lc5339Engine(t)
		if mode != "enforce" {
			engine.SetMode(mode)
		}
		for _, cmd := range lc5340Commands {
			want := engine.Evaluate(cmd, nil)
			for _, head := range lc5340Heads {
				lc5340Same(t, mode+": "+head+cmd, engine.Evaluate(head+cmd, nil), want)
			}
		}
	}
}

// The same through the call the hook makes: the command's own normalized
// paths and tree.
func TestLeadingCommentLinesAreSkipped_HookCall_5340(t *testing.T) {
	engine := lc5339Engine(t)
	eval := func(cmd string) EvalResult {
		n := normalize.NormalizeCommand(cmd, "/tmp")
		return engine.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp")
	}
	for _, cmd := range lc5340Commands {
		want := eval(cmd)
		for _, head := range lc5340Heads {
			lc5340Same(t, head+cmd, eval(head+cmd), want)
		}
	}
}

// What the change is, row by row: these decided differently before #5340.
func TestLeadingCommentText_IsNotReadAnyMore_5340(t *testing.T) {
	engine := lc5339Engine(t)
	for _, tc := range []struct {
		name, cmd string
		before    Decision // LeadingCommentStricter, the #5339 behaviour
		now       Decision
	}{
		{"a comment a rule matches, above a harmless command", "# zztext now\necho a", DecisionBlock, DecisionAudit},
		{"the same above two harmless commands", "# zztext now\necho a; echo b", DecisionBlock, DecisionAudit},
		{"a recorded word in the comment, above an allowed command", "# zznote\nzzok abc", DecisionAudit, DecisionAllow},
		{"any comment line above a command an anchored ALLOW rule allows", "# note\nzzok abc", DecisionAudit, DecisionAllow},
	} {
		if got := lc5339Eval(engine, tc.cmd, LeadingCommentStricter); got.Decision != tc.before {
			t.Errorf("%s: the stricter-of-two reading decided %v; the row needs %v to show a change", tc.name, got.Decision, tc.before)
		}
		if got := engine.Evaluate(tc.cmd, nil); got.Decision != tc.now {
			t.Errorf("%s: decided %v rules=%v; want %v", tc.name, got.Decision, got.TriggeredRules, tc.now)
		}
	}
}

// What is NOT skipped decides exactly as written.
func TestOnlyLeadingCommentLinesAreSkipped_5340(t *testing.T) {
	engine := lc5339Engine(t)
	for _, tc := range []struct{ name, cmd string }{
		{"a command that is only a comment", "# zztext now"},
		{"only comment lines", "# one\n# zztext now\n"},
		{"a comment further down", "echo a\n# zztext now\necho b"},
		{"a comment at the end of a line", "echo a # zztext now"},
		{"a carriage return in front of the hash", "\r# zztext now\necho a"},
		{"a hash that is not at the start of its line", "echo a\necho b # zztext now"},
		{"no comment at all", "zztext now"},
	} {
		want := lc5339Eval(engine, tc.cmd, LeadingCommentOff)
		got := engine.Evaluate(tc.cmd, nil)
		if tc.name == "a carriage return in front of the hash" {
			// #5342 blocks it for the carriage return; all that matters here
			// is that no line was skipped, so the as-written rule still fires.
			if !slices.Contains(got.TriggeredRules, "custom-block-zztext") {
				t.Errorf("%s: rules %v; the line must not be skipped", tc.name, got.TriggeredRules)
			}
			continue
		}
		lc5340Same(t, tc.name, got, want)
	}
}

// With an enforce list in audit-only mode: the listed rule keeps its block
// under comment lines, and a comment's own text keeps nothing.
func TestLeadingCommentLinesAreSkipped_EnforceList_5340(t *testing.T) {
	pol := DefaultPolicy()
	pol.EnforceRules = []string{"custom-block-zzread", "custom-block-zztext"}
	pol.Rules = append(pol.Rules,
		Rule{ID: "custom-block-zzread", Match: Match{CommandRegex: `zzread\s+/zz/secret`, CommandIntentExclude: []string{"is_bash_comment"}}, Decision: DecisionBlock, Reason: "zzread of the secret"},
		Rule{ID: "custom-block-zztext", Match: Match{CommandRegex: `zztext\s+now`}, Decision: DecisionBlock, Reason: "text anywhere"},
	)
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	engine.SetMode("audit-only")
	kept := engine.Evaluate("# note\nzzread /zz/secret", nil)
	lc5340Same(t, "listed rule under a comment line", kept, engine.Evaluate("zzread /zz/secret", nil))
	if kept.Decision != DecisionBlock {
		t.Errorf("listed rule under a comment line decided %v; want the kept BLOCK", kept.Decision)
	}
	if got := engine.Evaluate("# zztext now\necho a", nil); got.Decision == DecisionBlock {
		t.Errorf("a listed rule matched only the comment's text and kept a BLOCK: %v", got.TriggeredRules)
	}
}

// lc5340Hook evaluates a command the way the hook, `check` and shield-server
// do: its own normalized paths and tree, with a working directory.
func lc5340Hook(engine *Engine, cmd, cwd string) EvalResult {
	n := normalize.NormalizeCommand(cmd, cwd)
	return engine.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, cwd)
}

// A command under comment lines is judged on its own argv paths, so the
// protected-path check sees what it sees with no comment above. Found by the
// review of #5340: a heredoc marker in the comment makes the normalizer
// return no paths for the whole text, and the layer took that for "the
// caller gave none". The same rows decided AUDIT on main before #5340.
func TestLeadingCommentKeepsTheCommandsOwnPaths_5340(t *testing.T) {
	engine := lc5339Engine(t)
	key := "~/." + "ssh/zz" + "file"
	marker := "<" + "<"
	for _, c := range []string{"zzcopy " + key, "cp " + key + " /tmp/zzx"} {
		want := lc5340Hook(engine, c, "/tmp")
		if want.Decision != DecisionBlock || !slices.Contains(want.TriggeredRules, ProtectedPathRuleID) {
			t.Fatalf("control %q decided %v %v; want a protected-path BLOCK", c, want.Decision, want.TriggeredRules)
		}
		for _, head := range []string{
			"# note\n",
			"# x " + marker + "EOF\n",
			"# then write the config with cat " + marker + "EOF\n",
			"# usage: tool " + marker + "< input\n",
			"#!/bin/bash\n# heredoc below: " + marker + "'EOF'\n",
		} {
			lc5340Same(t, head+c, lc5340Hook(engine, head+c, "/tmp"), want)
		}
	}
	// A path that stands only in the comment is not the command's.
	lc5340Same(t, "a path in the comment only",
		lc5340Hook(engine, "# cat "+marker+"EOF "+key+"\necho a", "/tmp"), lc5340Hook(engine, "echo a", "/tmp"))
}

// The working directory reaches the reading below the comment lines: a
// relative operand resolves against it there as it does with no comment.
func TestLeadingCommentKeepsTheWorkingDirectory_5340(t *testing.T) {
	for _, pattern := range []string{"/zzroot/secret/**", "secret/**"} {
		pol := DefaultPolicy()
		pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, pattern)
		engine, err := NewEngineWithAnalyzers(pol, 2)
		if err != nil {
			t.Fatal(err)
		}
		c := "zzcopy secret/k"
		want := lc5340Hook(engine, c, "/zzroot")
		if want.Decision != DecisionBlock {
			t.Fatalf("%s: control %q decided %v %v; want a protected-path BLOCK", pattern, c, want.Decision, want.TriggeredRules)
		}
		lc5340Same(t, pattern+": relative operand under a comment", lc5340Hook(engine, "# note\n"+c, "/zzroot"), want)
	}
}

// A caller that passes no paths on purpose (Evaluate(cmd, nil), the accuracy
// corpus) still gets none under a comment line.
func TestLeadingCommentWithheldPathsStayWithheld_5340(t *testing.T) {
	engine := lc5339Engine(t)
	c := "zzcopy ~/." + "ssh/zz" + "file"
	if !slices.Contains(lc5340Hook(engine, c, "/tmp").TriggeredRules, ProtectedPathRuleID) {
		t.Fatalf("control: %q is not a protected-path BLOCK with its paths", c)
	}
	alone := engine.Evaluate(c, nil)
	if slices.Contains(alone.TriggeredRules, ProtectedPathRuleID) {
		t.Fatalf("control: Evaluate(cmd, nil) ran the protected-path check: %v", alone.TriggeredRules)
	}
	lc5340Same(t, "paths withheld, under a comment", engine.Evaluate("# note\n"+c, nil), alone)
}

// Comment lines that carry a character the built-in scan reports are not
// skipped: the command is read both ways, as before #5340. Such a character
// changes what a person sees whether or not the line runs.
//
// The characters are built from code points so this file holds none of them.
func TestLeadingCommentWithHiddenCharactersIsNotSkipped_5340(t *testing.T) {
	engine := lc5339Engine(t)
	at := func(codePoint rune) string { return string(codePoint) }
	// A zero-width character and a bidi override record (ADR-025); the
	// control characters stop. Known gap (#4920): on a tie the record is that
	// of the reading below the comment, so a recorded character in the comment
	// line alone is not named.
	for _, tc := range []struct {
		name, head, rule string
		want             Decision
		named            bool
	}{
		{"an escape sequence", "# note " + at(0x1b) + "[8m\n", "unicode-control-char", DecisionBlock, true},
		{"a zero-width space", "# no" + at(0x200b) + "te\n", "unicode-zero-width", DecisionAudit, false},
		{"a right-to-left override", "# no" + at(0x202e) + "te\n", "unicode-bidi-override", DecisionAudit, false},
		{"a carriage return inside the line", "# no" + at(0x0d) + "te\n", "unicode-control-char", DecisionBlock, true},
		// Review pass 2: a run of carriage returns that ends the last
		// comment line is inside the command text, and main reports it.
		{"two carriage returns ending the comment line", "# note" + at(0x0d) + at(0x0d) + "\n", "unicode-control-char", DecisionBlock, true},
		{"the same on the last of two comment lines", "# a\n# note" + at(0x0d) + at(0x0d) + at(0x0d) + "\n", "unicode-control-char", DecisionBlock, true},
	} {
		cmd := tc.head + "echo a"
		got := engine.Evaluate(cmd, nil)
		lc5340Same(t, tc.name, got, lc5339Eval(engine, cmd, LeadingCommentStricter))
		if got.Decision != tc.want || slices.Contains(got.TriggeredRules, tc.rule) != tc.named {
			t.Errorf("%s: decided %v %v; want %s, %s named = %v", tc.name, got.Decision, got.TriggeredRules, tc.want, tc.rule, tc.named)
		}
		// Not skipped does not mean read as written only: the command below
		// is still judged on its own, so a comment line cannot excuse it
		// (#5339) by carrying such a character.
		below := engine.Evaluate(tc.head+"zzread /zz/secret", nil)
		if below.Decision != DecisionBlock || !slices.Contains(below.TriggeredRules, "custom-block-zzread") {
			t.Errorf("%s above a blocked command: decided %v %v; want BLOCK naming custom-block-zzread", tc.name, below.Decision, below.TriggeredRules)
		}
	}
	// Controls: the same comment in plain text is skipped, and so is one
	// with Windows line endings (a carriage return directly before the line
	// feed is a line ending, not a character inside the line).
	lc5340Same(t, "plain text", engine.Evaluate("# note\necho a", nil), engine.Evaluate("echo a", nil))
	lc5340Same(t, "Windows line ending", engine.Evaluate("# note"+at(0x0d)+"\necho a", nil), engine.Evaluate("echo a", nil))
}

// A token in a comment line is in the agent's command text whether or not
// the line runs, so that comment is not skipped either. A comment that only
// names a credential variable, with no credential-shaped value, is.
//
// The token is built here and is not a real credential.
func TestLeadingCommentWithATokenIsNotSkipped_5340(t *testing.T) {
	engine := lc5339Engine(t)
	if !engine.runsGuardian() {
		t.Skip("this engine does not run the guardian, so nothing reads a token in a command")
	}
	token := "gh" + "p_" + strings.Repeat("zZ9", 12)
	if alone := engine.Evaluate("echo "+token, nil); !slices.Contains(alone.TriggeredRules, "guardian-secrets_in_command") {
		t.Fatalf("control: a token in a command decided %v %v; want guardian-secrets_in_command", alone.Decision, alone.TriggeredRules)
	}
	cmd := "# token " + token + "\necho a"
	got := engine.Evaluate(cmd, nil)
	lc5340Same(t, "a token in the comment", got, lc5339Eval(engine, cmd, LeadingCommentStricter))
	if got.Decision != DecisionBlock || !slices.Contains(got.TriggeredRules, "guardian-secrets_in_command") {
		t.Errorf("a token in the comment decided %v %v; want BLOCK naming guardian-secrets_in_command", got.Decision, got.TriggeredRules)
	}
	lc5340Same(t, "a credential variable named in the comment, no value",
		engine.Evaluate("# set API_TOKEN before you run this\necho a", nil), engine.Evaluate("echo a", nil))

	// The heuristic's lower tier is skipped. A credential-named assignment
	// whose value has no credential shape is recorded (AUDIT) when it stands
	// in a command; in a comment it is a mention, and is skipped like one.
	// The comment also holds text a rule matches, so "skipped" and "read as
	// written" decide differently and the row can tell them apart.
	lead := "# zztext now, with $env:API" + "_KEY = 'notarealvalue'\n"
	if f, ok := guardian.InlineSecretsFinding(lead); !ok || f.Decision != string(DecisionAudit) {
		t.Fatalf("control: the heuristic reads %q as (%v, %q); want its AUDIT tier", lead, ok, f.Decision)
	}
	if before := lc5339Eval(engine, lead+"echo a", LeadingCommentStricter); before.Decision != DecisionBlock {
		t.Fatalf("control: read as written, the comment decided %v %v; want the text rule's BLOCK", before.Decision, before.TriggeredRules)
	}
	lc5340Same(t, "a credential-named assignment in the comment, no credential shape",
		engine.Evaluate(lead+"echo a", nil), engine.Evaluate("echo a", nil))
	// A token above a blocked command: the command is still judged on its own.
	below := engine.Evaluate("# token "+token+"\nzzread /zz/secret", nil)
	if below.Decision != DecisionBlock || !slices.Contains(below.TriggeredRules, "custom-block-zzread") {
		t.Errorf("a token above a blocked command: decided %v %v; want BLOCK naming custom-block-zzread", below.Decision, below.TriggeredRules)
	}
}
