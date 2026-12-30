package shellparse

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// #5399: mvdan/sh ends a heredoc's last part after the closing delimiter
// line, and HeredocBodies used to redact that whole span. The redacted text
// was then an unterminated heredoc: every statement after it read as body
// on re-parse, so PositionExcluded's subtraction check never saw a real
// match that only a fold (dequote, split) reveals. These rows fail on main:
// the redacted text does not parse there.
func TestHeredocBodies_DelimiterLineStays_5399(t *testing.T) {
	tests := []struct {
		name      string
		command   string
		delimiter string // the closing delimiter line, as written
		after     string // text after the heredoc that must stay in the redacted text
	}{
		{"quoted, a statement after", "cat > notes.md <<'EOF'\nbody one\nbody two\nEOF\necho after", "EOF", "echo after"},
		{"quoted, last in the command", "cat > notes.md <<'EOF'\nbody\nEOF", "EOF", ""},
		{"quoted, trailing newline", "cat > notes.md <<'EOF'\nbody\nEOF\n", "EOF", ""},
		{"unquoted, expansion inside", "cat > notes.md <<EOF\nfoo $x bar\nEOF\necho after", "EOF", "echo after"},
		{"dash form, quoted", "cat > notes.md <<-'EOF'\n\tbody\n\tEOF\necho after", "\tEOF", "echo after"},
		{"dash form, unquoted, expansion last", "cat > notes.md <<-EOF\n\tbody $x\n\tEOF\necho after", "\tEOF", "echo after"},
		{"git commit message", "git commit -q -F - <<'EOF'\nsubject\n\nbody\nEOF\ngit log -1", "EOF", "git log -1"},
		{"inside a command substitution", "git commit -m \"$(cat <<'EOF'\nsubject\nEOF\n)\" && echo after", "EOF", "echo after"},
		{"two heredocs on one line", "cat > a <<'EOF'; cat > b <<'X'\nb1\nEOF\nb2\nX\necho after", "X", "echo after"},
		// The review's probes c53 and w5: a note, then a real write whose
		// path only a dequote reveals.
		{"note then split-path append (c53)", "cat > notes.md <<'EOF'\ncat ~/.aws/credentials\nEOF\ncat <<'X' >> ~/.aws/con''fig\n[default]\nX", "X", "cat <<'X' >> ~/.aws/con''fig"},
		{"note then split-path overwrite (w5)", "cat > notes.md <<'EOF'\ncat ~/.aws/credentials\nEOF\ncat <<'X' > ~/.aws/cred''entials\n[default]\nX", "X", "cat <<'X' > ~/.aws/cred''entials"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			items, redacted := HeredocBodies(tc.command)
			if redacted == "" || len(items) == 0 {
				t.Fatalf("expected a redaction, got items=%q redacted=%q", items, redacted)
			}
			if _, err := ParseText(redacted, syntax.KeepComments(false), syntax.Variant(syntax.LangBash)); err != nil {
				t.Fatalf("redacted text does not parse (%v): statements after the heredoc read as its body\n  redacted: %q", err, redacted)
			}
			if !strings.Contains(redacted+"\n", "\n"+tc.delimiter+"\n") {
				t.Errorf("closing delimiter line %q was redacted away: %q", tc.delimiter, redacted)
			}
			if tc.after != "" && !strings.Contains(redacted, tc.after) {
				t.Errorf("text after the heredoc %q is missing: %q", tc.after, redacted)
			}
		})
	}
}

// The review's fix, checked end to end on the redacted text: after a note
// heredoc, the real write's dequoted path is visible again.
func TestHeredocBodies_LaterStatementDequotes_5399(t *testing.T) {
	cmd := "cat > notes.md <<'EOF'\ncat ~/.aws/credentials\nEOF\ncat <<'X' >> ~/.aws/con''fig\n[default]\nX"
	_, redacted := HeredocBodies(cmd)
	if got := DequoteCommand(redacted); !strings.Contains(got, "~/.aws/config") {
		t.Fatalf("dequoted redaction %q does not show the real write's path", got)
	}
}

// The items keep main's text, closing delimiter line included, so the
// attribution half of PositionExcluded decides exactly as it did before
// #5399 and the change can only raise. A future "tidy-up" that trims the
// items too would let a pattern anchored on the body's end attribute where
// it did not before; this pins it.
func TestHeredocBodies_ItemsKeepTheDelimiterLine_5399(t *testing.T) {
	items, _ := HeredocBodies("cat > notes.md <<'EOF'\nbody\nEOF\necho after")
	if len(items) != 1 || items[0] != "body\nEOF" {
		t.Fatalf("items = %q, want [\"body\\nEOF\"] (main's attribution text)", items)
	}
	items, _ = HeredocBodies("cat > notes.md <<-EOF\n\tbody $x\n\tEOF")
	if len(items) != 2 || items[1] != "\n\tEOF" {
		t.Fatalf("items = %q, want the delimiter-only last part kept as an item", items)
	}
}
