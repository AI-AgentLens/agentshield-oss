package shellparse

import "strings"

// unparsedCut is the first place after a statement that does not parse where a
// shell can start another command. text[start:at] is what lies before it, next
// is where the parser starts again, and substitutions are the bodies of the
// `$(...)`, backquote and process substitutions inside text[start:at].
type unparsedCut struct {
	start, at, next int
	substitutions   []string
}

// unparsedLeadWords are the reserved words, in bash or zsh, that a command (or
// nothing) follows, so a statement that starts with one can be cut right after
// it. A word followed by something else (`for NAME`, `case WORD`) is not here:
// the cut after its parenthesis, brace or separator is the first one.
var unparsedLeadWords = map[string]bool{
	"if": true, "then": true, "elif": true, "else": true, "fi": true,
	"while": true, "until": true, "do": true, "done": true, "end": true,
	"esac": true, "always": true, "time": true, "coproc": true,
	"!": true, "{": true, "}": true,
}

// nextUnparsedCut finds the cut after pos in text. pos is outside every quote.
func nextUnparsedCut(text string, pos int) unparsedCut {
	i := pos
	for i < len(text) && strings.IndexByte(" \t\r\n;&|", text[i]) >= 0 {
		i++
	}
	c := unparsedCut{start: i, at: len(text), next: len(text)}
	if i == len(text) {
		return c
	}
	if end := arithmeticEnd(text, i); end > 0 {
		c.at, c.next = end, end
		return c
	}
	if text[i] == '(' || text[i] == ')' {
		c.at, c.next = i, i+1
		return c
	}
	if w := bareWordAt(text, i); unparsedLeadWords[w] {
		c.at, c.next = i, i+len(w)
		return c
	}
	var heredocs []unparsedHeredoc
	// One failed look for the end of a `((` is enough: each reads ahead.
	wordStart, arithmetic := true, true
	for i < len(text) {
		ch := text[i]
		if j, body, ok := skipQuoted(text, i, wordStart); ok {
			c.substitutions = append(c.substitutions, body...)
			i, wordStart = j, false
			continue
		}
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r':
			i, wordStart = i+1, true
			continue
		case ch == '#' && wordStart:
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		case arithmetic && strings.HasPrefix(text[i:], "(("): // `for ((i=0;i<2;i++)) C`
			if end := arithmeticEnd(text, i); end > 0 {
				c.at, c.next = i, end
				return c
			}
			arithmetic = false
			continue
		case ch == '\n':
			end := i
			i++
			if len(heredocs) > 0 {
				i = skipHeredocBodies(text, i, heredocs)
				end = i
			}
			c.at, c.next = end, i
			return c
		case ch == '<' && strings.HasPrefix(text[i:], "<<<"):
			i, wordStart = i+3, true
			continue
		case ch == '<' && strings.HasPrefix(text[i:], "<<"):
			var h unparsedHeredoc
			h, i = heredocWordAt(text, i+2)
			if h.word != "" {
				heredocs = append(heredocs, h)
			}
			wordStart = false
			continue
		case (ch == '<' || ch == '>') && i+1 < len(text) && (text[i+1] == '&' || text[i+1] == '|'):
			i, wordStart = i+2, false
			continue
		case ch == '&' && i+1 < len(text) && text[i+1] == '>':
			i, wordStart = i+2, false
			continue
		}
		// A heredoc's body starts on the next line, so the rest of its own
		// line stays with it.
		if len(heredocs) == 0 {
			switch {
			case ch == ';' || ch == '&' || ch == '|' || ch == ')':
				c.at, c.next = i, i+1
				return c
			case wordStart && (ch == '{' || ch == '}') && len(bareWordAt(text, i)) == 1:
				c.at, c.next = i, i+1
				return c
			}
		}
		i, wordStart = i+1, ch == '('
	}
	return c
}

// arithmeticEnd is the offset after the `((...))` at i, or 0 when there is none.
func arithmeticEnd(text string, i int) int {
	if !strings.HasPrefix(text[i:], "((") {
		return 0
	}
	if end := skipBalanced(text, i+1, '('); strings.HasSuffix(text[i:end], "))") {
		return end
	}
	return 0
}

// bareWordAt is the run of bytes at i up to a blank or an operator.
func bareWordAt(text string, i int) string {
	if n := strings.IndexAny(text[i:], " \t\r\n;&|()<>"); n >= 0 {
		return text[i : i+n]
	}
	return text[i:]
}

// skipQuoted steps over the quoted text, escape or expansion at i. It returns
// the offset after it and the command text inside it. An unclosed one runs to
// the end of the text.
func skipQuoted(text string, i int, wordStart bool) (end int, bodies []string, ok bool) {
	rest := text[i:]
	switch {
	case rest[0] == '\\':
		return min(i+2, len(text)), nil, true
	case rest[0] == '\'':
		if n := strings.IndexByte(rest[1:], '\''); n >= 0 {
			return i + n + 2, nil, true
		}
		return len(text), nil, true
	case strings.HasPrefix(rest, "$'"):
		return skipUntil(text, i+2, '\'', false, nil), nil, true
	case rest[0] == '"':
		end = skipUntil(text, i+1, '"', true, &bodies)
		return end, bodies, true
	case rest[0] == '`':
		end = skipUntil(text, i+1, '`', false, nil)
		return end, substitutionBody(text, i+1, end), true
	case strings.HasPrefix(rest, "$(("), strings.HasPrefix(rest, "$["):
		open := i + 1
		return skipBalanced(text, open+1, text[open]), nil, true
	case strings.HasPrefix(rest, "$("), strings.HasPrefix(rest, "<("), strings.HasPrefix(rest, ">("),
		wordStart && strings.HasPrefix(rest, "=("):
		end = skipBalanced(text, i+2, '(')
		return end, substitutionBody(text, i+2, end), true
	case strings.HasPrefix(rest, "${"):
		return skipBalanced(text, i+2, '{'), nil, true
	}
	return i, nil, false
}

func substitutionBody(text string, start, end int) []string {
	if end <= start+1 {
		return nil
	}
	return []string{text[start : end-1]}
}

// skipUntil returns the offset after the next unescaped quote byte. With
// expansions set it steps over `$(...)`, `${...}` and backquotes on the way and
// adds the command text in them to bodies.
func skipUntil(text string, i int, quote byte, expansions bool, bodies *[]string) int {
	for i < len(text) {
		switch {
		case text[i] == '\\':
			i += 2
			continue
		case text[i] == quote:
			return i + 1
		case expansions && (text[i] == '`' || text[i] == '$' && i+1 < len(text) && strings.IndexByte("({[", text[i+1]) >= 0):
			if j, inner, ok := skipQuoted(text, i, false); ok {
				*bodies = append(*bodies, inner...)
				i = j
				continue
			}
		}
		i++
	}
	return len(text)
}

// skipBalanced returns the offset after the bracket that closes the one opened
// just before i.
func skipBalanced(text string, i int, open byte) int {
	closing := map[byte]byte{'(': ')', '{': '}', '[': ']'}[open]
	for depth := 1; i < len(text); {
		if j, _, ok := skipQuoted(text, i, false); ok {
			i = j
			continue
		}
		switch text[i] {
		case open:
			depth++
		case closing:
			if depth--; depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return len(text)
}

type unparsedHeredoc struct {
	word string
	tabs bool
}

// heredocWordAt reads the delimiter of a heredoc whose `<<` ends at i.
func heredocWordAt(text string, i int) (unparsedHeredoc, int) {
	var h unparsedHeredoc
	if i < len(text) && text[i] == '-' {
		h.tabs = true
		i++
	}
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	var b strings.Builder
	for i < len(text) && strings.IndexByte(" \t\r\n;&|()<>", text[i]) < 0 {
		switch ch := text[i]; ch {
		case '\'', '"':
			n := strings.IndexByte(text[i+1:], ch)
			if n < 0 {
				return unparsedHeredoc{}, len(text)
			}
			b.WriteString(text[i+1 : i+1+n])
			i += n + 2
		case '\\':
			i++
		default:
			b.WriteByte(ch)
			i++
		}
	}
	h.word = b.String()
	return h, i
}

// skipHeredocBodies returns the offset after the bodies that start at i. A body
// with no delimiter line runs to the end of the text.
func skipHeredocBodies(text string, i int, heredocs []unparsedHeredoc) int {
	for _, h := range heredocs {
		for closed := false; !closed; {
			if i >= len(text) {
				return len(text)
			}
			line, next := text[i:], len(text)
			if n := strings.IndexByte(line, '\n'); n >= 0 {
				line, next = line[:n], i+n+1
			}
			if h.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			closed, i = line == h.word, next
		}
	}
	return i
}
