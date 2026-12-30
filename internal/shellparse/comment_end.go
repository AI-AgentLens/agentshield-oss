package shellparse

import (
	"regexp"

	"mvdan.cc/sh/v3/syntax"
)

var (
	// backslashLine is a line that ends in a backslash, also in front of a
	// carriage return.
	backslashLine = regexp.MustCompile(`(?m)^[^\n]*\\\r?$`)
	// commentStart is a `#` where a word can start.
	commentStart = regexp.MustCompile("(?:^|[\\s;&|()'\"`])#")
)

// CommentEndReading returns command with the last backslash of each comment line
// written as a space, or "" when there is none (#5638, ADR-061).
//
// A shell ends a comment at the newline, whatever stands in front of it. The
// parser (mvdan.cc/sh up to v3.14.1) reads the backslash as a line continuation,
// so in
//
//	echo start # note \
//	<command>
//
// the second line became more words of the echo, and an ALLOW rule for echo
// could decide the whole text.
//
// A line counts unless every `#` on it stands in quotes, or in a heredoc, that
// end before the backslash: `gh pr create --title "fix (#12)" \` really goes on.
// Only a command that parses can show that, so in one that does not, every such
// line counts. That can be wrong, and so can a `#` in a text a shell is given
// (`bash -c '…'`), which counts too. It must stay a second reading, kept only
// when it is stricter. Every other byte keeps its place.
func CommentEndReading(command string) string {
	var out []byte
	var spans []byteSpan
	parsed := false
	for _, line := range backslashLine.FindAllStringIndex(command, -1) {
		end := line[1] - 1
		if command[end] == '\r' {
			end--
		}
		starts := commentStart.FindAllStringIndex(command[line[0]:end], -1)
		if len(starts) == 0 {
			continue
		}
		if !parsed {
			parsed = true
			spans = quotedSpans(command)
		}
		for _, s := range starts {
			if !quotedBefore(spans, line[0]+s[1]-1, end) {
				if out == nil {
					out = []byte(command)
				}
				out[end] = ' '
				break
			}
		}
	}
	return string(out)
}

// quotedSpans is the byte range of every quoted string and heredoc body of
// command, or nil when it does not parse.
func quotedSpans(command string) (spans []byteSpan) {
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return nil
	}
	add := func(n syntax.Node) { spans = append(spans, byteSpan{int(n.Pos().Offset()), int(n.End().Offset())}) }
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			add(n)
		case *syntax.Redirect:
			if n.Hdoc != nil {
				add(n.Hdoc)
			}
		}
		return true
	})
	return spans
}

// quotedBefore reports whether a span holds hash and ends at or before backslash.
func quotedBefore(spans []byteSpan, hash, backslash int) bool {
	for _, s := range spans {
		if s.start <= hash && hash < s.end && s.end <= backslash {
			return true
		}
	}
	return false
}
