package shellparse

import "testing"

// The in_heredoc label needs a heredoc, not the two characters (#5630).
// The file names are made up; nothing here is run.
func TestCatTeeRedirectsHeredoc(t *testing.T) {
	const f = "/home/probe/notes.txt"
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		// A real heredoc or here-string on cat or tee.
		{"cat heredoc to a file", "cat > out.md <<'EOF'\nsome text\nEOF", true},
		{"cat dash heredoc", "cat <<-EOF\n\tsome text\n\tEOF", true},
		{"cat here-string", "cat <<< 'some text'", true},
		{"tee heredoc", "tee out.md <<EOF\nsome text\nEOF", true},
		{"sudo tee heredoc", "sudo tee /tmp/out.conf <<EOF\nsome text\nEOF", true},
		{"after another statement", "mkdir -p d && cat > d/a.md <<EOF\nsome text\nEOF", true},
		{"path to cat", "/bin/cat <<EOF\nsome text\nEOF", true},

		// The characters, but no heredoc.
		{"in a trailing comment", "cat " + f + " # <<", false},
		{"as a single-quoted word", "cat " + f + " '<<'", false},
		{"as a double-quoted word", "cat " + f + ` "<<"`, false},
		{"escaped", "cat " + f + ` \<\<`, false},
		{"inside a quoted argument", "tee " + f + " 'a << b'", false},
		{"no characters at all", "cat " + f, false},

		// A heredoc, but on another program.
		{"heredoc on python after cat", "cat " + f + "; python3 - <<EOF\nprint(1)\nEOF", false},
		{"heredoc on bash", "bash <<EOF\ncat " + f + "\nEOF", false},
		{"a program whose name ends in cat", "zcat <<EOF\nsome text\nEOF", false},

		// Does not parse.
		{"unparseable", "cat <<EOF 'unterminated", false},
		// The parser (mvdan.cc/sh v3.14.1) rejects the next two. v3.15.0
		// accepts them (#5282), and they then turn true, which is right: a
		// heredoc with an empty or unfinished body is still a heredoc.
		{"a heredoc with no end line", "tee out.md << EOF", false},
		{"a heredoc whose body never ends", "tee out.md << EOF\nsome text", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CatTeeRedirectsHeredoc(tc.text); got != tc.want {
				t.Errorf("CatTeeRedirectsHeredoc(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}
