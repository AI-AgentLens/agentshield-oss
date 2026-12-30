package shellparse

import (
	"strings"
	"testing"
)

// A comment ends at the newline, whatever stands in front of it (#5638). `~`
// marks the backslash the reading turns into a space.
func TestCommentEndReading(t *testing.T) {
	for _, tc := range []struct{ name, marked string }{
		{"after a command", "echo a # note ~\nls"},
		{"a line of its own", "# note ~\nls"},
		{"in front of a carriage return", "echo a # note ~\r\nls"},
		{"after a real continuation", "echo a \\\n b # note ~\nls"},
		{"two comment lines", "echo a # x ~\n# y ~\nls"},
		{"a quoted hash, then a comment", "echo 'fix (#12)' # x ~\nls"},
		{"a quote in the comment", "echo a # it's ~\nls 'b'"},
		{"in a substitution in quotes", "echo \"$(echo a # x ~\nls)\""},
		{"in a text a shell is given", "bash -c 'echo a # x ~\nls'"},
		{"in a heredoc", "bash <<'E'\necho a # x ~\nls\nE"},
		{"the joined text does not parse", "echo a # x ~\nif true; then ls; fi"},
		{"a zsh spelling bash rejects", ": ${(U)HOME}; echo a # x ~\nls"},
		{"after a semicolon", "echo a;# x ~\nls"},
		{"two backslashes", "echo a # x \\~\nls"},

		{"a title with a number goes on", "gh pr create --title \"fix (#12)\" \\\n --body b"},
		{"a quoted colour goes on", "plot --c '#fff' \\\n --d 1"},
		{"a hash inside a word", "echo a#b \\\n c"},
		{"an address with a fragment", "curl https://x.example/a#b \\\n -o f"},
		{"no backslash", "echo a # note\nls"},
		{"a space after the backslash", "echo a # note \\ \nls"},
		{"no comment", "echo a \\\n b"},
		{"empty", ""},
	} {
		command := strings.ReplaceAll(tc.marked, "~", "\\")
		want := strings.ReplaceAll(tc.marked, "~", " ")
		if command == want {
			want = ""
		}
		if got := CommentEndReading(command); got != want {
			t.Errorf("%s:\n%q\ngot  %q\nwant %q", tc.name, command, got, want)
		}
	}
}

// The reason for the reading. When this fails, the parser ends a comment at the
// newline itself (mvdan.cc/sh v3.15.0 does), and ADR-061 says what to remove.
func TestParserJoinsALineOntoAComment(t *testing.T) {
	file, err := ParseText("echo a # note \\\nls")
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Stmts) != 1 {
		t.Errorf("%d statements: the parser is fixed, so CommentEndReading can go (ADR-061)", len(file.Stmts))
	}
}
