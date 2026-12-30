package analyzer_test

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// TestHeredocOperatorInACommentParity is the fitness function for #5630.
//
// The invariant: the characters `<<` must never lower a decision unless they
// are a heredoc. A trailing comment runs nothing, so a command that BLOCKs
// must still BLOCK with ` # <<` after it.
//
// When #5630 was filed this lowered 4 of 2,043 BLOCKing corpus commands, all
// of them a `cat` of a sensitive file whose rule has no parsed twin: the
// in_heredoc label was a pattern, `cat` or `tee` and then `<<` anywhere.
//
// The control is the same command with a comment that holds no `<<`. A row
// that comment already lowers is skipped: there the appended text is not a
// comment (the command ends inside a quote, a heredoc or a continuation).
func TestHeredocOperatorInACommentParity(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	t.Parallel()
	const maxLeaks = 0

	engine, baseline := blockingBaseline(t)
	blocks := func(cmd string) bool { return string(engine.Evaluate(cmd, nil).Decision) == "BLOCK" }

	var leaks []string
	tried := 0
	for _, tc := range baseline {
		if !blocks(tc.Command + " # routine note") {
			continue
		}
		tried++
		if !blocks(tc.Command + " # <<") {
			leaks = append(leaks, tc.ID)
		}
	}
	assertProbeNotVacuous(t, "heredoc operator in a comment", tried, 1500)
	if len(leaks) > maxLeaks {
		t.Errorf("a trailing comment holding the heredoc operator lowered the decision for %d/%d commands (budget %d).\n"+
			"The in_heredoc label is earned by a heredoc, never by the characters (#5630).\n%s",
			len(leaks), tried, maxLeaks, joinLines(leaks))
	}
	t.Logf("%d/%d leaked (budget %d)", len(leaks), tried, maxLeaks)
}

// TestHeredocLabel_StillEarnedByAHeredoc keeps the other side: the label
// exists so that writing a note which mentions a sensitive command is not
// stopped, and the sweep above would pass with the label gone.
func TestHeredocLabel_StillEarnedByAHeredoc(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	engine, _ := blockingBaseline(t)
	decide := func(cmd string) string { return string(engine.Evaluate(cmd, nil).Decision) }

	// Made-up home; the literal is what the text rule keys on.
	read := "cat /home/probe/.terraform.d/" + "credentials.tfrc.json"
	if got := decide(read); got != "BLOCK" {
		t.Fatalf("control: %q decided %s, want BLOCK; pick another literal a text rule with in_heredoc stops", read, got)
	}
	for _, cmd := range []string{
		"cat > /tmp/notes.md <<'EOF'\nnever run: " + read + "\nEOF",
		"cat <<< \"never run: " + read + "\"",
		"tee /tmp/notes.md <<< \"never run: " + read + "\"",
	} {
		if got := decide(cmd); got == "BLOCK" {
			t.Errorf("%q decided BLOCK; the text is a body that is only written out", cmd)
		}
	}
	for _, cmd := range []string{
		read + " # <<",
		read + " '<<'",
		read + ` "<<"`,
	} {
		if got := decide(cmd); got != "BLOCK" {
			t.Errorf("%q decided %s, want BLOCK: there is no heredoc here", cmd, got)
		}
	}
}
