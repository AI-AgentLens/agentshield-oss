package shellparse

import (
	"strings"
	"testing"
	"time"
)

// A heredoc without its delimiter line runs to the end of the text in bash, zsh
// and sh, and the command runs. The parser rejects it; the reading closes it.
func TestCloseHeredocs(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"no delimiter line", "C > f <<'EOF'\nbody\n", "C > f <<'EOF'\nbody\nEOF\n"},
		{"no newline at the end", "C > f <<EOF\nbody", "C > f <<EOF\nbody\nEOF\n"},
		{"no body", "C > f << 'EOF'", "C > f << 'EOF'\nEOF\n"},
		{"an indented delimiter", "C > f <<EOF\nbody\n  EOF\n", "C > f <<EOF\nbody\n  EOF\nEOF\n"},
		{"a delimiter with text after it", "C <<EOF\nbody\nEOF; D\n", "C <<EOF\nbody\nEOF; D\nEOF\n"},
		{"a tab heredoc", "C <<-EOF\n\tbody\n", "C <<-EOF\n\tbody\nEOF\n"},
		{"a quoted word with a space", "C <<'E F'\nbody\n", "C <<'E F'\nbody\nE F\n"},
		{"a word with a backtick", "C <<'E`F'\nbody\n", "C <<'E`F'\nbody\nE`F\n"},
		{"statements before it", "A; B\nC > f <<E\nbody\n", "A; B\nC > f <<E\nbody\nE\n"},
		{"the second of two", "C <<A <<B\na\nA\nb\n", "C <<A <<B\na\nA\nb\nB\n"},
		{"both of two", "C <<A <<B\na\n", "C <<A <<B\na\nA\nB\n"},
		{"after a zsh group", "{ echo hi }\nC > f <<E\nbody\n", "{ echo hi ; }\nC > f <<E\nbody\nE\n"},
		{"no body, after a zsh word", "C > f <<'E'; : ${(U)X}", "C > f <<'E'; : ${X}\nE\n"},
		{"no body, in a zsh group", "() { C > f <<E }", "{ C > f <<E ; }\nE\n"},
		// The text after the word stays body: the shells run none of it.
		{"a command in the body", "C > f <<E\nD\n) }\n", "C > f <<E\nD\n) }\nE\n"},

		{"closed", "C <<E\nbody\nE\n", ""},
		{"no heredoc", "C; D", ""},
		{"another error", "C )", ""},
		{"an unclosed quote", "C 'x <<E\nbody\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := closeHeredocs(tc.in)
			if got != tc.want {
				t.Errorf("closeHeredocs(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if got != "" && !parsesAsBash(got) {
				t.Errorf("%q does not parse", got)
			}
		})
	}
	// The reading uses it, alone and behind a form no parser accepts.
	for in, want := range map[string]string{
		"C > f <<'E'\nbody\n":                    "C > f <<'E'\nbody\nE\n",
		"for i (1 2) echo $i\nC > f <<E\nbody\n": "echo $i\nC > f <<E\nbody\nE",
	} {
		if got := UnparsedReading(in); strings.TrimSpace(got) != strings.TrimSpace(want) {
			t.Errorf("UnparsedReading(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// ZshReading kept no statement whose heredoc has an empty body: it wrote `:`.
func TestZshReading_KeepsAnEmptyHeredoc(t *testing.T) {
	for in, want := range map[string]string{
		"{ C > f <<'E' }\nE\n":          "{ C > f <<'E' ; }\nE\n",
		": ${(U)X}; C > f <<-E\nE\nD\n": ": ${X}; C > f <<-E\nE\nD\n",
		"{ C <<A <<B }\nA\nB\n":         "{ C <<A <<B ; }\nA\nB\n",
		"{ C <<A <<B }\na\nA\nB\n":      "{ C <<A <<B ; }\na\nA\nB\n",
	} {
		if got := ZshReading(in); got != want {
			t.Errorf("ZshReading(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// Many unclosed heredocs in one long text stop at the bound.
func TestCloseHeredocs_IsBounded(t *testing.T) {
	text := "C" + strings.Repeat(" <<E", 400) + "\n" + strings.Repeat("body\n", 20000)
	start := time.Now()
	closeHeredocs(text)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
