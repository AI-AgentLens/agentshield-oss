package shellparse

import "testing"

func TestSplitLeadingCommentLines(t *testing.T) {
	cases := []struct{ name, in, lead, body string }{
		{"no comment", "echo a", "", "echo a"},
		{"one comment line", "# note\necho a", "# note\n", "echo a"},
		{"shebang line", "#!/bin/bash\necho a", "#!/bin/bash\n", "echo a"},
		{"indented comment", "  \t# note\necho a", "  \t# note\n", "echo a"},
		{"two comment lines and a blank one", "# one\n\n# two\necho a\necho b", "# one\n\n# two\n", "echo a\necho b"},
		{"comment only", "# note", "# note", ""},
		{"comment only, with newline", "# note\n", "# note\n", ""},
		{"comment lines only", "# one\n  # two\n", "# one\n  # two\n", ""},
		{"blank lines only are not a comment", "\n\n", "", "\n\n"},
		{"blank line, then a command", "\necho a", "", "\necho a"},
		{"blank line, comment, command", "\n# note\necho a", "\n# note\n", "echo a"},
		{"a later comment stays in the body", "echo a\n# note\necho b", "", "echo a\n# note\necho b"},
		{"a trailing comment stays in the body", "echo a # note", "", "echo a # note"},
		{"a backslash does not continue a comment", "# note \\\necho a", "# note \\\n", "echo a"},
		{"a carriage return at the end of the comment line", "# note\r\necho a", "# note\r\n", "echo a"},
		{"a carriage return in front of the hash is not a blank", "\r# x; echo a\necho b", "", "\r# x; echo a\necho b"},
		{"a line of one carriage return ends the run", "# note\n\r\necho a", "# note\n", "\r\necho a"},
		{"a hash inside a word is not a comment", "echo a#b", "", "echo a#b"},
		{"empty", "", "", ""},
	}
	for _, c := range cases {
		lead, body := SplitLeadingCommentLines(c.in)
		if lead != c.lead || body != c.body {
			t.Errorf("%s: SplitLeadingCommentLines(%q) = (%q, %q), want (%q, %q)", c.name, c.in, lead, body, c.lead, c.body)
		}
		if lead+body != c.in {
			t.Errorf("%s: the two parts do not add up to the input", c.name)
		}
	}
}
