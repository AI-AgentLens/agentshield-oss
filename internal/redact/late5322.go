package redact

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// The #5322 stage: a credential-named assignment whose separator the name
// patterns do not read.
//
// Every name-based pattern spells its separator ['"]?\s*[=:]\s*['"]?, so it
// misses the value in three everyday shapes:
//
//   - backslash-escaped JSON inside a double-quoted shell string, the shape of
//     an agent's API call: curl -d "{\"api_key\":\"<value>\"}" (and with
//     spaces around the colon, and with the escaping doubled, \\\");
//   - an escaped quote after a plain separator: bash -c "export TOKEN=\"<v>\"";
//   - Go's short assignment and Make's conditional one: token := "<v>",
//     API_KEY ?= <v>.
//
// The stage has one rule per name-based pattern (escapedRules). Each is its
// twin's name, boundary included, and its twin's value test (class, minimum
// length, and credentialLike where the twin uses it), joined by
// escapedSeparator, which matches ONLY the forms above: the twin's own
// separators (= or :, quoted plainly or not at all) are not matched here
// (TestLate5322_ReadsOnlyNewSeparators), so where the twin decides, this stage
// adds nothing. Only the value is hidden; the name and the separator stay, so
// the record still says what was set.
//
// It runs after #5306's stage, over its whole output (see lateStages), so it
// can only hide more than main (TestLate5322_NeverShowsMoreThanMain).
//
// Not read here, measured on the replay of the repository's test commands and
// tool calls (#5322): a quoted name and value as call arguments,
// setenv("TOKEN", "<v>"). The one value of that shape the replay holds that
// passes a twin's value test is a JSON key read as a value, not a secret.

// escapedSeparator is a separator the twins' ['"]?\s*[=:]\s*['"]? does not
// read, in three alternatives:
//   - an escaped quote closes the name: \"api_key\":\"<v>\", \"token\": <v>;
//   - the operator is := or ?=: token := "<v>", API_KEY ?= <v>;
//   - an escaped quote opens the value: TOKEN=\"<v>\", "token":\"<v>\".
//
// Each alternative needs "\" followed by a quote, or ":=" or "?=", in the
// text (hasNewSeparator, TestLate5322_GateIsSound).
const escapedSeparator = `(?:\\+['"]\s*(?::=|\?=|[=:])\s*(?:\\*['"])?|['"]?\s*(?::=|\?=)\s*(?:\\*['"])?|['"]?\s*[=:]\s*\\+['"])`

// escapedRuleSpec is one rule: its twin's name and value parts.
type escapedRuleSpec struct {
	twin  string // the pattern it mirrors, for the tests and the reader
	name  string
	value string
	// trim: the value's class takes "\", so the run it matches ends with the
	// escape of the closing quote (\"<v>\"). Those backslashes are not value:
	// they are dropped, and what is left must pass the value test on its own,
	// as strict as the twin, which stops at the plain quote.
	trim bool
	// credential: the value must also be credentialLike (the *KEY rule).
	credential bool
	// suffixes are lowercase ASCII strings, one of which every match of name
	// ends with: the scan's cheap test before it runs the name's pattern
	// (TestLate5322_SuffixesCoverEveryName).
	suffixes []string
}

// escapedRuleSpecs, in the early stage's order, then the late stages'. Each
// name and value is copied from its twin in redact.go, late.go or
// late5306.go; TestLate5322_RulesMirrorTheirTwins holds them to it.
var escapedRuleSpecs = []escapedRuleSpec{
	{twin: "aws", name: `(?:aws_access_key_id|aws_secret_access_key|aws_session_token)`, value: `[A-Za-z0-9/+=]{20,}`,
		suffixes: []string{"aws_access_key_id", "aws_secret_access_key", "aws_session_token"}},
	{twin: "github", name: `(?:github_token|gh_token|github_pat)`, value: `[A-Za-z0-9_-]{30,}`,
		suffixes: []string{"github_token", "gh_token", "github_pat"}},
	{twin: "api key", name: `(?:api_key|apikey|api-key|secret_key|secretkey|secret-key|access_token|auth_token)`, value: `[A-Za-z0-9_.~+/=-]{16,}`,
		suffixes: []string{"api_key", "apikey", "api-key", "secret_key", "secretkey", "secret-key", "access_token", "auth_token"}},
	{twin: "authorization bearer", name: `authorization`, value: `bearer\s+[^\s'"]{6,}`, trim: true,
		suffixes: []string{"authorization"}},
	{twin: "token", name: `(?:\b|_)token`, value: `[A-Za-z0-9_.~+/=-]{12,}`,
		suffixes: []string{"token"}},
	{twin: "password", name: `(?:password|passwd|pwd|secret)`, value: `[^\s'"]{8,}`, trim: true,
		suffixes: []string{"password", "passwd", "pwd", "secret"}},
	{twin: "authorization any scheme", name: `(?:\b|_)(?:proxy-)?authorization`, value: `(?:[A-Za-z][A-Za-z0-9_-]*\s+)?[A-Za-z0-9_.~+/=-]{12,}`,
		suffixes: []string{"authorization"}},
	{twin: "x- header", name: `\bx-(?:api-key|auth-token|access-token)`, value: `[A-Za-z0-9_.~+/=-]{12,}`,
		suffixes: []string{"x-api-key", "x-auth-token", "x-access-token"}},
	{twin: "private-token", name: `\bprivate-token`, value: `[A-Za-z0-9_.~+/=-]{12,}`,
		suffixes: []string{"private-token"}},
	{twin: "cookie header", name: `\b(?:set-)?cookie`, value: `(?:[^\s'"=;]+=[^\s'";]*;\s*)*[^\s'"=;]+=[A-Za-z0-9_.~+/=%-]{20,}`,
		suffixes: []string{"cookie"}},
	{twin: "KEY", name: `key`, value: `[A-Za-z0-9_.~+/=-]{20,}`, credential: true,
		suffixes: []string{"key"}},
}

// escapedRule is a compiled rule. re is the whole pattern, the reference the
// scan is held to (TestLate5322_HideMatchesPlainRegexp); the scan uses the
// name alone, anchored at its end (nameEnd), and the separator and value
// anchored at their start (sepValue). whole is the value test alone, for a
// trimmed value.
type escapedRule struct {
	escapedRuleSpec
	re       *regexp.Regexp
	nameEnd  *regexp.Regexp
	sepValue *regexp.Regexp
	whole    *regexp.Regexp
	lasts    string // the last letter of each suffix, lowercase
	escapes  string // the characters a quote's escape is made of (trim)
	// literal: the name is the alternation of its suffixes and nothing else,
	// so the longest suffix that ends the text is where its match starts.
	literal bool
}

var escapedRules = compileRules(escapedRuleSpecs, escapedSeparator, `\`)

// compileRules compiles specs with separator between each name and value.
func compileRules(specs []escapedRuleSpec, separator, escapes string) []escapedRule {
	out := make([]escapedRule, len(specs))
	for i, sp := range specs {
		r := escapedRule{
			escapedRuleSpec: sp,
			re:              regexp.MustCompile(`(?i)` + sp.name + separator + `(` + sp.value + `)`),
			nameEnd:         regexp.MustCompile(`(?i)(?:` + sp.name + `)$`),
			sepValue:        regexp.MustCompile(`(?i)^(?:` + separator + `)(` + sp.value + `)`),
			escapes:         escapes,
			whole:           regexp.MustCompile(`(?i)^(?:` + sp.value + `)$`),
			literal:         sp.name == "(?:"+strings.Join(sp.suffixes, "|")+")" || (len(sp.suffixes) == 1 && sp.name == sp.suffixes[0]),
		}
		for _, suf := range sp.suffixes {
			if l := suf[len(suf)-1:]; !strings.Contains(r.lasts, l) {
				r.lasts += l
			}
		}
		out[i] = r
	}
	return out
}

// namePrefixRoom is how far before a suffix the scan reads what a name's
// pattern adds to it: the longest optional prefix (_proxy-, 7 bytes; set-
// with the long s, 5) and the character before the name, which \b reads.
const namePrefixRoom = 16

// hasNewSeparator reports whether s holds what every escapedSeparator
// alternative needs: a backslash before a quote, ":=" or "?=". A text without
// one is returned as it is, at the cost of four substring scans.
func hasNewSeparator(s string) bool {
	return strings.Contains(s, `\"`) || strings.Contains(s, `\'`) || strings.Contains(s, ":=") || strings.Contains(s, "?=")
}

// separatorStarts returns, in order, every position at which a name can end
// and escapedSeparator start. Every name ends in an ASCII letter, and every
// match of a rule holds one of the separator's cores, from which the name's
// end follows:
//   - an escaped quote, a run of "\" then a quote: in the first alternative
//     the run starts right after the name; in the third, the name is followed
//     by ['"]?\s*[=:]\s* and then the run;
//   - ":=" or "?=": in the second alternative, the name is followed by
//     ['"]?\s* and then the operator.
//
// A position no name ends at is passed over by the name test.
func separatorStarts(s string) []int {
	var ends []int
	add := func(e int) {
		if e > 0 {
			ends = append(ends, e)
		}
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case (c == '"' || c == '\'') && s[i-1] == '\\':
			b := i - 1
			for b > 0 && s[b-1] == '\\' {
				b--
			}
			add(b)
			if j := spaceBack(s, b); j > 0 && (s[j-1] == '=' || s[j-1] == ':') {
				add(quoteBack(s, spaceBack(s, j-1)))
			}
		case c == '=' && (s[i-1] == ':' || s[i-1] == '?'):
			add(quoteBack(s, spaceBack(s, i-1)))
		}
	}
	return sortedUnique(ends)
}

// sortedUnique sorts ends and drops its duplicates, in place.
func sortedUnique(ends []int) []int {
	if len(ends) < 2 {
		return ends
	}
	sort.Ints(ends)
	out := ends[:1]
	for _, e := range ends[1:] {
		if e != out[len(out)-1] {
			out = append(out, e)
		}
	}
	return out
}

// spaceBack is i moved back over the characters \s matches.
func spaceBack(s string, i int) int {
	for i > 0 {
		switch s[i-1] {
		case ' ', '\t', '\n', '\f', '\r':
			i--
		default:
			return i
		}
	}
	return i
}

// quoteBack is i moved back over one quote, if there is one before it.
func quoteBack(s string, i int) int {
	if i > 0 && (s[i-1] == '"' || s[i-1] == '\'') {
		return i - 1
	}
	return i
}

// nameBefore returns where r's name ending at e starts, the leftmost start
// r's pattern can take there, or -1. The suffix test decides a literal name;
// for a name with a boundary or an optional prefix it is a cheap superset,
// and the name's pattern decides, on the few bytes before the suffix.
func (r escapedRule) nameBefore(s string, e int) int {
	if e == 0 {
		return -1
	}
	last := s[e-1]
	if 'A' <= last && last <= 'Z' {
		last += 'a' - 'A'
	}
	if strings.IndexByte(r.lasts, last) < 0 {
		return -1
	}
	n := -1
	for _, suf := range r.suffixes {
		n = max(n, suffixFold(s[:e], suf))
	}
	if n < 0 {
		return -1
	}
	if r.literal {
		return e - n
	}
	lo := max(0, e-n-namePrefixRoom)
	loc := r.nameEnd.FindStringIndex(s[lo:e])
	if loc == nil {
		return -1
	}
	return lo + loc[0]
}

// suffixFold returns how many bytes of s's end spell suf, a lowercase ASCII
// name, as (?i) compares, or -1: an ASCII letter in either case, and k or s
// also as the Kelvin sign or the long s, the two runes outside ASCII that
// (?i) folds onto an ASCII letter.
func suffixFold(s, suf string) int {
	i := len(s)
	for j := len(suf) - 1; j >= 0; j-- {
		if i == 0 {
			return -1
		}
		c, b := suf[j], s[i-1]
		if b < utf8.RuneSelf {
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != c {
				return -1
			}
			i--
			continue
		}
		r, n := utf8.DecodeLastRuneInString(s[:i])
		if !(c == 'k' && r == '\u212a') && !(c == 's' && r == '\u017f') {
			return -1
		}
		i -= n
	}
	return len(s) - i
}

// escapedKeyRule is the *KEY rule alone, for lateNamed's parent keys.
var escapedKeyRule = func() []escapedRule {
	for _, r := range escapedRules {
		if r.twin == "KEY" {
			return []escapedRule{r}
		}
	}
	panic("redact: no KEY rule in escapedRuleSpecs")
}()

// stage5322 is the #5322 stage: each rule in turn over the text.
func stage5322(s string) string { return hideEscapedNames(s) }

func hideEscapedNames(s string) string { return hideEscaped(escapedRules, s) }

// hideEscapedKeys is the *KEY rule alone.
func hideEscapedKeys(s string) string { return hideEscaped(escapedKeyRule, s) }

func hideEscaped(rules []escapedRule, s string) string {
	if !hasNewSeparator(s) {
		return s
	}
	return hideAt(rules, separatorStarts, s)
}

// hideAt applies rules in turn, each at the positions starts gives for the
// text as the rule before it left it.
func hideAt(rules []escapedRule, starts func(string) []int, s string) string {
	ends := starts(s)
	for _, r := range rules {
		if out := r.hide(s, ends); out != s {
			s = out
			ends = starts(s)
		}
	}
	return s
}

// hide replaces the value of each of r's matches in s that passes r's value
// test. ends is separatorStarts(s). It finds what r.re's FindAll finds
// (TestLate5322_HideMatchesPlainRegexp) without walking s once per rule: at
// each position a name of r ends, the separator and value are matched
// anchored there, and a match starting inside the previous one is passed
// over, as FindAll passes over it. The cost is a byte scan and, at each
// separator, a suffix test; the regexps run only where a name stands.
func (r escapedRule) hide(s string, ends []int) string {
	var b strings.Builder
	pos, from := 0, 0
	for _, e := range ends {
		st := r.nameBefore(s, e)
		if st < from {
			continue
		}
		loc := r.sepValue.FindStringSubmatchIndex(s[e:])
		if loc == nil {
			continue
		}
		from = e + loc[1]
		vs, ve, ok := r.valueSpan(s, e+loc[2], e+loc[3])
		if !ok {
			continue
		}
		b.WriteString(s[pos:vs])
		b.WriteString(redactedPlaceholder)
		pos = ve
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

// A tool call's arguments can name a value where no pattern reads the name
// with it (#5322 item 2):
//
//   - in a sibling field, {"key": "STRIPE_KEY", "value": "<v>"}, the shape of
//     a set-variable tool. The early stage judges a "name" sibling this way,
//     not a "key" one. The value is judged as the assignment
//     <key>:=<value>, by every rule of this stage, each with its twin's value
//     test: the "value" field is by construction the named variable's value,
//     as it is for the early stage's "name" sibling.
//   - in a key above it, {"host_key": {"value": "<v>"}}. The early stage
//     carries the nearest secret key down, but only for the names its own
//     patterns know, so a *KEY parent did not count. Here the nearest key
//     the *KEY rule reads as a credential's name is carried down, and every
//     string below it is judged by the *KEY rule alone: an object under a key
//     holds the key's attributes as well as its value (a type, a path, a
//     description), and the *KEY rule's credential test is what tells them
//     apart. The looser tests of the header rules would hide a description
//     under an authorization or x-api-key object whose first word is long,
//     so those parents are not carried.
//
// lateNamed walks the object the late stages returned. When the judgement
// hides more than the value alone, the whole value goes, as the early stage's
// keyed does. It only ever replaces a string with the placeholder.
func lateNamed(args map[string]interface{}, parent string) map[string]interface{} {
	if args == nil {
		return nil
	}
	key, _ := args["key"].(string)
	out := make(map[string]interface{}, len(args))
	for k, v := range args {
		out[k] = lateNamedValue(k, v, parent)
		if s, ok := out[k].(string); ok && k == "value" && key != "" {
			out[k] = assignedValue(hideEscapedNames, key, s)
		}
	}
	return out
}

func lateNamedValue(k string, v interface{}, parent string) interface{} {
	switch t := v.(type) {
	case string:
		if parent != "" {
			return assignedValue(hideEscapedKeys, parent, t)
		}
		return t
	case map[string]interface{}:
		return lateNamed(t, namedParent(k, parent))
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = lateNamedValue(k, e, parent)
		}
		return out
	default:
		return v
	}
}

// assignedValue is value, or the placeholder when hide hides more of
// name:=value than of value alone.
func assignedValue(hide func(string) string, name, value string) string {
	if value == "" || value == redactedPlaceholder {
		return value
	}
	if hide(name+":="+value) != name+":="+hide(value) {
		return redactedPlaceholder
	}
	return value
}

// namedParent is the key an object under k is judged under: k when the *KEY
// rule reads it as a credential's name, otherwise the nearest such key above
// (parent).
func namedParent(k, parent string) string {
	if k != "" && assignedValue(hideEscapedKeys, k, credentialProbe) == redactedPlaceholder {
		return k
	}
	return parent
}

// credentialProbe passes the *KEY rule's value test: 42 characters, mixed
// case and digits.
var credentialProbe = strings.Repeat("Aa0", 14)

// valueSpan applies r's value test to the value s[vs:ve] its pattern
// matched, and returns the span to hide.
func (r escapedRule) valueSpan(s string, vs, ve int) (int, int, bool) {
	v := s[vs:ve]
	if r.trim {
		v = strings.TrimRight(v, r.escapes)
		ve = vs + len(v)
		if !r.whole.MatchString(v) {
			return 0, 0, false
		}
	}
	if (r.credential && !credentialLike(v)) || followsEmptyString(s, vs) {
		return 0, 0, false
	}
	return vs, ve, true
}
