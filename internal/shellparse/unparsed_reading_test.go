package shellparse

import (
	"strings"
	"testing"
	"time"
)

// UnparsedReading (#5613): the statements of a command both parsers reject.
// Inert stand-ins only; TestZshReadingParity runs the corpus behind these forms.
func TestUnparsedReading(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		// The zsh forms of the issue, each in front of a command C.
		{"short for", `for i (1 2) echo $i; C`, "echo $i; C"},
		{"short for with a glob list", `for f (*.go(N)) C1 $f 2>&1 | C2 > o`, "C1 $f 2>&1 | C2 > o"},
		{"brace for", `for i in 1 2; { echo $i }; C`, "echo $i\nC"},
		{"repeat with do", `repeat 2 do echo hi; done; C`, "repeat 2 \n echo hi\nC"},
		{"brace if", `if [[ -n a ]] { echo hi }; C`, "[[ -n a ]]\necho hi\nC"},
		{"brace if and else", `if true; { C1 } else { C2 }; C`, "true;\nC1 \n else \n C2\nC"},
		{"if with one command", `if (( 1 )) C`, "(( 1 ))\nC"},
		{"brace while into a pipe", `while (( 1 )) { a } | b; C`, "(( 1 ))\na   | b\nC"},
		{"arithmetic for", `for ((i=0;i>2;i++)) C`, "C"},
		{"always", `{ a } always { b }; C`, "a \n always \n b\nC"},
		{"anonymous function with arguments", `() { echo $1 } x; C`, "echo $1 \n x\nC"},
		{"brace case", `case a { a) C1 ;; b) C2 ;; }; C`, "a\nC1\nb\nC2\nC"},

		// Bash runs the lines before a syntax error.
		{"stray parenthesis on the last line", "C1; C2 &\n)", "C1; C2 &"},
		{"stray fi on the last line", "C\nfi", "C"},

		// Text that is data stays data.
		{"separators in quotes", `for i (1) echo 'a; b' "c ) d; $(e | f)"; C`, "echo 'a; b' \"c ) d; $(e | f)\"; C"},
		{"an unclosed quote runs to the end", `echo don't; C`, ""},
		{"a comment", "for i (1) C1 # don't ; x\nC2", "C1 # don't ; x\nC2"},
		{"a heredoc body", "for i (1) cat > f <<'E'\nx; don't\n) }\nE\nC", "cat > f <<'E'\nx; don't\n) }\nE\nC"},
		{"a heredoc in a zsh group", "{ cat <<E }\nx } y\nE\nC; for i (1) a", "cat <<E  \nx } y\nE\nC;\na"},
		{"a heredoc before the statement that fails", "cat <<E; for i (1) x\nbody\nE\nC", "C"},
		{"a descriptor copy is not a separator", "for i (1) C 2>&1", "C 2>&1"},

		// A statement whose own words do not parse gives up its substitutions.
		{"a substitution in a loop list", "for i ($(C1; C2)) C", "C1; C2\nC"},
		{"a backslash in an assignment name", `for i (1) export FO\O=1`, "export FOO=1"},

		// No reading: another reading covers it, or there is nothing to read.
		{"bash parses it", `for i in 1; do C; done`, ""},
		{"zsh parses it", `: ${(U)HOME}; C`, ""},
		{"empty", ``, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := UnparsedReading(tc.in)
			if got != tc.want {
				t.Errorf("UnparsedReading(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if got != "" && !parsesAsBash(got) {
				t.Errorf("reading %q does not parse as bash", got)
			}
		})
	}
}

// Every look ahead in the scan reads the rest of the text, so a text built to
// make each one fail must not make the reading quadratic. The text stays under
// the parser's bracket limit (maxBrackets), past which nothing is read.
func TestUnparsedReading_LongTextIsBounded(t *testing.T) {
	const n = 24_000
	for name, unit := range map[string]string{
		"parentheses": "x((", "spaced arithmetic": "x ((", "braces": "{ x } ", "separators": "x ) ;",
		"quotes": "'x' ) ", "heredocs": "<<E ) ", "backquotes": "`x` ) ", "short loops": "for i (1) x;",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			UnparsedReading("for i (1) x; " + strings.Repeat(unit, n/len(unit)))
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("a %d-byte text took %s", n, took)
			}
		})
	}
}
