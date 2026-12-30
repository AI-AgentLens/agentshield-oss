package shellparse

import (
	"regexp"
	"strings"
)

// The Python a recorded here-document was made of (#5385, ADR-027). A program
// passes only when every word and every sign in it is listed here or is a
// variable it binds, so nothing has to be known about the ways Python can run
// text. Add a name only for a recorded command, and never one that can run,
// import, write or look up another name.
var (
	pyKeywords = wordSet("None and else for if in not")
	pyCalls    = wordSet("len list max print set") // open has its own form
	pyKwargs   = wordSet("encoding errors flags")
	pyModules  = map[string]map[string]bool{
		"sys":  wordSet("argv"),
		"json": wordSet("load"),
		"html": wordSet("unescape"),
		"re":   wordSet("S I escape findall finditer search sub"),
	}
	pyAttrs = wordSet("end get group items lower read split start")

	// pyBuiltins are Python's other builtin functions. A program that binds
	// one of these names may still reach the builtin (`for eval in []: pass`).
	pyBuiltins = wordSet("abs aiter all anext any apply ascii bin bool breakpoint buffer bytearray bytes callable chr " +
		"classmethod cmp coerce compile complex copyright credits delattr dict dir divmod enumerate eval exec execfile exit " +
		"file filter float format frozenset getattr globals hasattr hash help hex id input int intern isinstance issubclass " +
		"iter len license list locals long map max memoryview min next object oct open ord pow print property quit range " +
		"raw_input reduce reload repr reversed round set setattr slice sorted staticmethod str sum super tuple type unichr " +
		"unicode vars xrange zip")

	pyImportLine = regexp.MustCompile(`^import[ \t]+(sys|json|re|html)([ \t]*,[ \t]*(sys|json|re|html))*[ \t]*(\n|;|$)`)
	pyOpenRead   = regexp.MustCompile(`^open\((\w+|sys\.argv\[\d+\])(\s*,\s*((encoding|errors)\s*=\s*)?['"](rb?|utf-?8|ignore|replace)['"])*\s*\)`)
	pyWord       = regexp.MustCompile(`^[A-Za-z_]\w*`)
	pyString     = regexp.MustCompile(`(?s)^([rRbBfF]?)("""|'''|"|')`)
	pyFormatted  = regexp.MustCompile(`\{([^{}]*)\}`)
	pyAssign     = regexp.MustCompile(`^[ \t]*=[^=]`)
	pyLoopOver   = regexp.MustCompile(`^[ \t]*(,[ \t]*\w+[ \t]*)*in\b`)
)

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

// pythonOnlyReads reports whether body is made only of the pieces above.
func pythonOnlyReads(body string) bool {
	bound, used := map[string]bool{}, []string{}
	depth, prev, inFor := 0, "\n", false // prev is the last token, "s" for a string or number
	for rest := body; rest != ""; {
		if prev == "\n" && pyImportLine.MatchString(rest) {
			rest = rest[len(pyImportLine.FindString(rest)):]
			continue
		}
		if m := pyString.FindStringSubmatch(rest); m != nil {
			text, after, ok := cutPythonString(rest[len(m[0]):], m[2])
			if !ok {
				return false
			}
			if strings.EqualFold(m[1], "f") {
				for _, e := range pyFormatted.FindAllStringSubmatch(text, -1) {
					used = append(used, e[1]) // anything but a variable is not bound
				}
				if strings.ContainsAny(pyFormatted.ReplaceAllString(text, ""), "{}") {
					return false
				}
			}
			rest, prev = after, "s"
			continue
		}
		if w := pyWord.FindString(rest); w != "" {
			after := rest[len(w):]
			if strings.HasPrefix(after, "'") || strings.HasPrefix(after, `"`) {
				return false // a prefix pyString does not know: rf'{code}'
			}
			called := strings.HasPrefix(strings.TrimLeft(after, " \t\n"), "(")
			switch {
			case prev == ".":
				if !pyAttrs[w] {
					return false
				}
			case pyKeywords[w]:
				inFor = w == "for" || (inFor && w != "in")
				if called && w != "in" && w != "if" && w != "and" && w != "not" && w != "else" {
					return false
				}
			case pyModules[w] != nil:
				attr := ""
				if strings.HasPrefix(after, ".") {
					attr = pyWord.FindString(after[1:])
				}
				if !pyModules[w][attr] {
					return false
				}
				after = after[1+len(attr):]
			case w == "open":
				m := pyOpenRead.FindString(rest)
				if m == "" {
					return false
				}
				if arg := pyWord.FindString(m[len("open("):]); arg != "sys" {
					used = append(used, arg)
				}
				w, after = ")", rest[len(m):]
			case pyCalls[w]:
				if !called {
					return false
				}
			case called || pyBuiltins[w]:
				return false
			case pyAssign.MatchString(after) && depth > 0:
				if !pyKwargs[w] {
					return false
				}
			case pyAssign.MatchString(after), inFor && pyLoopOver.MatchString(after):
				bound[w] = true
			default:
				used = append(used, w)
			}
			rest, prev = after, w
			continue
		}
		c := rest[0]
		switch {
		case c == ' ' || c == '\t':
			rest = rest[1:]
			continue
		case c >= '0' && c <= '9':
			prev = "s"
		case c == '(' || c == '[' || c == '{':
			// A call on anything but a name listed above.
			if c == '(' && (prev == ")" || prev == "]" || prev == "}" || prev == "s") {
				return false
			}
			depth++
			prev = string(c)
		case c == ')' || c == ']' || c == '}':
			depth--
			prev = string(c)
		case c == '\n' || c == ';':
			if depth == 0 {
				prev = "\n"
			}
		case strings.IndexByte("+,-.:=", c) >= 0:
			prev = string(c)
		default: // an operator, a comment, a backslash or a letter outside ASCII
			return false
		}
		rest = rest[1:]
	}
	for _, w := range used {
		if !bound[w] {
			return false
		}
	}
	return body != ""
}

// cutPythonString splits s after the closing quote.
func cutPythonString(s, quote string) (text, after string, ok bool) {
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case strings.HasPrefix(s[i:], quote):
			return s[:i], s[i+len(quote):], true
		case s[i] == '\n' && len(quote) == 1:
			return "", "", false
		}
	}
	return "", "", false
}
