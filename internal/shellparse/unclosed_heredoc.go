package shellparse

import (
	"errors"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// maxUnclosedHeredocs bounds how many heredocs closeHeredocs closes. Each one
// costs a parse of the text.
const maxUnclosedHeredocs = 8

// closeHeredocs returns text with a delimiter line added for every heredoc that
// has none, or "" when it has no such heredoc or still does not parse.
//
// bash, zsh and sh end an unclosed heredoc at the end of the text and run the
// command (bash prints a warning). The parser rejects the whole text, so
// `cat > FILE <<'EOF'` with a forgotten or an indented `EOF` left the parsed
// rules nothing to read. The added lines are what the shells assume.
//
// The result is a text for UnparsedReading, which only ever raises a decision.
func closeHeredocs(text string) string { return closeHeredocsAs(text, ZshReading) }

// closeHeredocsAs is closeHeredocs with the reading tried when the closed text
// is not bash.
func closeHeredocsAs(text string, read func(string) string) string {
	for range maxUnclosedHeredocs {
		stop, ok := unclosedHeredocWord(text)
		if !ok {
			return ""
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += stop + "\n"
		if parsesAsBash(text) {
			return text
		}
		if reading := read(text); reading != "" {
			return reading
		}
	}
	return ""
}

// readsWithEmptyHeredoc reports whether bash reads a statement's text, cut off
// after its own line, once its heredocs are closed. The parser gives an empty
// heredoc body no node, so ZshReading sees such a statement without its end
// line and would write it `:`.
func readsWithEmptyHeredoc(stmt string) bool {
	return closeHeredocsAs(stmt, func(string) string { return "" }) != ""
}

// unclosedHeredocWord returns the delimiter of the heredoc the parser stopped
// at. The parser names it only in its message; TestCloseHeredocs fails if a new
// version words that differently.
func unclosedHeredocWord(text string) (string, bool) {
	for _, lang := range []syntax.LangVariant{syntax.LangBash, syntax.LangZsh} {
		_, err := ParseText(text, syntax.KeepComments(false), syntax.Variant(lang))
		var parseErr syntax.ParseError
		if !errors.As(err, &parseErr) {
			continue
		}
		quoted, ok := strings.CutPrefix(parseErr.Text, "unclosed here-document ")
		if !ok {
			continue
		}
		if stop, err := strconv.Unquote(quoted); err == nil && !strings.Contains(stop, "\n") {
			return stop, true
		}
	}
	return "", false
}
