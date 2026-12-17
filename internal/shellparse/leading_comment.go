package shellparse

import "strings"

// SplitLeadingCommentLines cuts cmd after its leading run of lines that are
// blank or whose first non-blank character is `#`: lead is that run, body is
// the rest (#5339). lead is "" when the first line with anything on it is not
// a comment, and when the run holds blank lines only.
//
// It is lexical on purpose. At the very start of a command text nothing is
// open (no quote, no heredoc, no line continuation), so a line that begins
// with `#` there is a comment in sh, bash and non-interactive zsh, and a
// backslash at its end does not continue it. Everything below the first line
// that is not a comment is left alone, for the parser.
//
// Only a space and a tab count as blanks in front of the `#`, as in
// normalize's comment-only check (#4013). A carriage return does not: to a
// shell it is an ordinary character, so a line that starts with one is a word
// and the rest of the line runs.
func SplitLeadingCommentLines(cmd string) (lead, body string) {
	i, sawComment := 0, false
	for i < len(cmd) {
		j := i
		for j < len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t') {
			j++
		}
		if j < len(cmd) && cmd[j] != '\n' && cmd[j] != '#' {
			break
		}
		if j < len(cmd) && cmd[j] == '#' {
			sawComment = true
		}
		nl := strings.IndexByte(cmd[j:], '\n')
		if nl < 0 {
			i = len(cmd)
			break
		}
		i = j + nl + 1
	}
	if !sawComment {
		return "", cmd
	}
	return cmd[:i], cmd[i:]
}
