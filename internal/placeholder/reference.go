package placeholder

import (
	"regexp"
	"strings"
)

// A value that is one plain variable reference is not key material either
// (#5562, ADR-038). ${ANTHROPIC_API_KEY} in an MCP config names where the key
// is; it is what a hardcoded key should be replaced with.
//
// The definition, exactly. All three hold, or the value is key material:
//
//  1. The whole quoted value is one of $NAME, ${NAME}, ${env:NAME} (Cursor, VS
//     Code) or ${input:NAME} (VS Code), or ${NAME:-} or ${NAME-} with nothing
//     after the operator (#5595). A default that holds text, or any other
//     operator, is not on the list, because the text can be a key.
//  2. NAME is shaped like a variable name and not like a key (referenceName).
//  3. The quote that ends the value is the one that opened it, and what
//     follows shows that the value ended there (valueEnds).

// refForm is the closed list of forms. $NAME is upper case only: a password
// may start with a dollar sign ("$ecret..."), and only the environment
// variable spelling tells the two apart. Inside braces lower case is a name too.
var refForm = regexp.MustCompile(`^(?:\$([A-Z_][A-Z0-9_]*)|\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}|\$\{([A-Za-z_][A-Za-z0-9_]*):?-\}|\$\{input:([A-Za-z_][A-Za-z0-9_-]*)\})$`)

// refWord is one word of a name, lower-cased: letters with at most four digits
// after them (key, oauth2), at most four digits with at most three letters
// after them (2024, 2fa), or letter-digit-letter (k8s, e2e). The 16-letter bound is
// longer than "authentication" and shorter than every vendor's key body.
var refWord = regexp.MustCompile(`^(?:[a-z]{1,16}[0-9]{0,4}|[0-9]{1,4}[a-z]{0,3}|[a-z][0-9][a-z])$`)

const (
	maxRefName       = 64 // longer than any variable name we have seen
	maxRefDigitWords = 2  // AB12_CD34_EF56_GH78 is a licence key, not a name
)

// plainReference reports whether v is, whole, one plain variable reference.
func plainReference(v string) bool {
	m := refForm.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	if m[1] != "" {
		// $NAME: also at least two words. One upper-case run after a dollar
		// sign reads as a password as easily as a name.
		return referenceName(m[1], 2)
	}
	return referenceName(m[2]+m[3]+m[4], 1)
}

// referenceName reports whether name is shaped like a variable name: one
// letter case, made of at least minWords short words (refWord) joined by '_'
// (or '-', which refForm admits for ${input:} only). A generated key mixes
// case, mixes digits into its letters, or runs on without a separator, and
// fails one of the three.
func referenceName(name string, minWords int) bool {
	lower := strings.ToLower(name)
	if len(name) > maxRefName || (name != lower && name != strings.ToUpper(name)) {
		return false
	}
	words, digitWords := 0, 0
	for _, w := range strings.FieldsFunc(lower, func(r rune) bool { return r == '_' || r == '-' }) {
		if !refWord.MatchString(w) {
			return false
		}
		words++
		if strings.ContainsAny(w, "0123456789") {
			digitWords++
		}
	}
	return words >= minWords && digitWords <= maxRefDigitWords
}

// quotedReference reports whether s[a:b] is a plain reference that is the
// whole of a quoted value: the same quote stands on both sides, and the value
// ends there.
func quotedReference(s string, a, b int) bool {
	if a == 0 || b >= len(s) {
		return false
	}
	q := s[a-1]
	return (q == '"' || q == '\'') && s[b] == q && plainReference(s[a:b]) && valueEnds(s[b+1:])
}

const blanks = " \t\r\n\v\f"

// bareMember and quotedMember are the start of another member: a name, then ':'
// or '='.
var (
	bareMember   = regexp.MustCompile(`^[A-Za-z_$@][A-Za-z0-9_.$@/-]*[ \t]*[:=]`)
	quotedMember = regexp.MustCompile(`^(?:"[A-Za-z0-9_.$@/-]+"|'[A-Za-z0-9_.$@/-]+')[ \t]*[:=]`)
)

// valueEnds reports whether rest, the text after a value's closing quote,
// shows that the value ended there. A string can go on past its quote: the
// shell glues a word to it, and every language has its own way to join the
// next literal. Those ways are not a closed list, so this names the few texts
// that may follow a lone value and refuses all others, comments included.
// After optional spaces:
//
//   - the end of the text, with or without line breaks before it;
//   - a closing '}' or ']';
//   - a comma or a line break, then a closing '}' or ']', or the next member.
//     Without the comma that member's name must be unquoted: Python and C join
//     a string on the next line to this one, also when ':' follows it.
func valueEnds(rest string) bool {
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" || closes(rest) {
		return true
	}
	next := strings.TrimLeft(rest, blanks)
	comma := false
	switch {
	case rest[0] == ',':
		comma = true
		next = strings.TrimLeft(rest[1:], blanks)
	case rest[0] == '\n' || strings.HasPrefix(rest, "\r\n"):
		if next == "" {
			return true
		}
	default:
		return false
	}
	return closes(next) || bareMember.MatchString(next) || (comma && quotedMember.MatchString(next))
}

func closes(s string) bool { return s != "" && (s[0] == '}' || s[0] == ']') }
