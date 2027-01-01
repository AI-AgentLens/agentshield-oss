package hookentry

import (
	"strings"
	"unicode/utf8"
)

// jsRegexInvalid reports whether JavaScript's `new RegExp(s)` certainly
// throws. Cursor compiles every hook's matcher that way and rejects the file
// when one throws (#5184).
//
// It finds the plain mistakes: a trailing backslash, an open class or group,
// a stray ")", a group JavaScript lacks, a repeat with nothing to repeat, and a class range or a count
// that runs backwards. A pattern it does not follow counts as valid, so it
// never reports a file that Cursor loads. Go's own regexp cannot decide this:
// it refuses look-ahead and back-references, which JavaScript accepts.
func jsRegexInvalid(s string) bool {
	r := []rune(s)
	depth := 0
	repeatable := false // whether a repeat may follow here
	for i := 0; i < len(r); i++ {
		switch r[i] {
		case '\\':
			if i+1 == len(r) {
				return true
			}
			i++
			// \b and \B are assertions; nothing repeats them.
			repeatable = r[i] != 'b' && r[i] != 'B'
		case '[':
			end, bad := jsClass(r, i+1)
			if bad {
				return true
			}
			i, repeatable = end, true
		case '(':
			depth++
			repeatable = false
			if i+1 < len(r) && r[i+1] == '?' {
				if jsGroupInvalid(r, i+2) {
					return true
				}
				i++
			}
		case ')':
			if depth == 0 {
				return true
			}
			depth--
			repeatable = true
		case '|', '^', '$':
			repeatable = false
		case '*', '+', '?':
			if !repeatable {
				return true
			}
			repeatable = false
			if i+1 < len(r) && r[i+1] == '?' {
				i++
			}
		case '{':
			end, backwards := jsCount(r, i+1)
			if end < 0 {
				repeatable = true // a literal brace
				continue
			}
			if !repeatable || backwards {
				return true
			}
			i, repeatable = end, false
			if i+1 < len(r) && r[i+1] == '?' {
				i++
			}
		default:
			repeatable = true
		}
	}
	return depth != 0
}

// jsGroupInvalid reports whether the text after "(?" opens no group
// JavaScript has: (?: (?= (?! (?< and the flag form (?i: are groups, and (?i)
// is not one.
func jsGroupInvalid(r []rune, i int) bool {
	if i < len(r) && strings.ContainsRune("=!<", r[i]) {
		return false
	}
	for i < len(r) && strings.ContainsRune("ims-", r[i]) {
		i++
	}
	return i >= len(r) || r[i] != ':'
}

// jsClass reads a character class from just after its "[" and returns the
// index of its "]". bad means it never ends, or holds a range of two plain
// characters that runs backwards.
func jsClass(r []rune, i int) (end int, bad bool) {
	if i < len(r) && r[i] == '^' {
		i++
	}
	const none = rune(-1)
	last := none // the plain character a "-" here would start a range from
	for ; i < len(r); i++ {
		switch {
		case r[i] == ']':
			return i, false
		case r[i] == '\\':
			i, last = jsEscapeEnd(r, i), none
			// `\d-z` is one item: the "-" and what follows it start no range.
			if i+2 < len(r) && r[i+1] == '-' && r[i+2] != ']' {
				i += 2
				if r[i] == '\\' {
					i = jsEscapeEnd(r, i)
				}
			}
		case r[i] == '-' && last != none && i+1 < len(r) && r[i+1] != ']':
			i++
			if r[i] == '\\' {
				i = jsEscapeEnd(r, i)
			} else if r[i] < last && last <= 0xffff && last != utf8.RuneError {
				// JavaScript compares UTF-16 halves, so a range that touches a
				// character past U+FFFF, or half of one (which Go reads as
				// U+FFFD), is left to it.
				return 0, true
			}
			last = none
		default:
			last = r[i]
		}
	}
	return 0, true
}

// jsEscapeEnd returns the last index an escape in a class may reach, from
// the index of its backslash. The letters and digits after \x, \u, \c or a
// number may belong to it.
func jsEscapeEnd(r []rune, i int) int {
	i++
	if i < len(r) && strings.ContainsRune("xuc0123456789", r[i]) {
		for i+1 < len(r) && isASCIIAlnum(r[i+1]) {
			i++
		}
	}
	return i
}

func isASCIIAlnum(c rune) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// jsCount reads a repeat count from just after its "{": n}, n,} or n,m}. end
// is the index of its "}", or -1 when the text is no count and the brace is
// literal.
func jsCount(r []rune, i int) (end int, backwards bool) {
	digits := func() string {
		from := i
		for i < len(r) && '0' <= r[i] && r[i] <= '9' {
			i++
		}
		return string(r[from:i])
	}
	low := digits()
	if low == "" {
		return -1, false
	}
	if i < len(r) && r[i] == '}' {
		return i, false
	}
	if i >= len(r) || r[i] != ',' {
		return -1, false
	}
	i++
	high := digits()
	if i >= len(r) || r[i] != '}' {
		return -1, false
	}
	return i, high != "" && numberLess(high, low)
}

// numberLess compares two runs of digits of any length as numbers.
func numberLess(a, b string) bool {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}
