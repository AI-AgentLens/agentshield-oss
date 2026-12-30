package analyzer

import (
	"regexp/syntax"
	"unicode"
)

// unboundedReach is lineReach's answer for a pattern whose match can run over
// any number of non-blank lines.
const unboundedReach = -1

// maxLineReach is the widest window worth cutting: past it the whole text is
// tested, as for an unbounded pattern.
const maxLineReach = 16

// lineReach returns the most times one match of pattern can step from a
// non-blank line to the next non-blank line, or unboundedReach. A match that
// touches a line therefore lies inside that line, lineReach non-blank lines on
// each side of it, and the blank lines between them. Go's zero-width
// assertions read one character further, which every window carries
// (ADR-007, line_window.go).
//
// It is a property of the pattern alone. Nothing here reads shell syntax. A
// construct it does not know is unbounded.
//
//   - A character that can be a newline steps over one line end.
//   - A repeat of whitespace steps once however long it runs, because the
//     lines it crosses are blank: `\s+` is 1.
//   - An unlimited repeat of anything else that can hold a newline, such as
//     `[^;]*`, is unbounded.
func lineReach(pattern string) int {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return unboundedReach
	}
	n, _ := reachOf(re)
	if n > maxLineReach {
		return unboundedReach
	}
	return n
}

// reachOf returns re's line reach, and whether every string re matches is
// whitespace only (the empty string included).
func reachOf(re *syntax.Regexp) (reach int, blank bool) {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch,
		syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0, true
	case syntax.OpAnyCharNotNL:
		return 0, false
	case syntax.OpAnyChar:
		return 1, false
	case syntax.OpLiteral:
		blank = true
		for _, r := range re.Rune {
			if r == '\n' {
				reach++
			}
			blank = blank && unicode.IsSpace(r)
		}
	case syntax.OpCharClass:
		blank = true
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo <= '\n' && '\n' <= hi {
				reach = 1
			}
			for r := lo; blank && r <= hi; r++ {
				blank = unicode.IsSpace(r)
			}
		}
	case syntax.OpCapture:
		return reachOf(re.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		blank = true
		for _, sub := range re.Sub {
			n, b := reachOf(sub)
			blank = blank && b
			switch {
			case n == unboundedReach || reach == unboundedReach:
				reach = unboundedReach
			case re.Op == syntax.OpConcat:
				reach += n
			default:
				reach = max(reach, n)
			}
		}
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		reach, blank = reachOf(re.Sub[0])
		switch {
		case reach <= 0 || blank || re.Op == syntax.OpQuest:
		case re.Op == syntax.OpRepeat && re.Max >= 0:
			reach *= re.Max
		default:
			reach = unboundedReach
		}
	default:
		return unboundedReach, false
	}
	// Whitespace alone crosses blank lines only, however many.
	if blank && reach > 1 {
		reach = 1
	}
	return reach, blank
}
