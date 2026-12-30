package redact

import (
	"regexp"
	"strings"
)

// The second #5322 stage: camelCase *Token names, and PowerShell's escapes.
//
// It runs after stage5322, over its whole output (see lateStages), so it can
// only hide more than main (TestLate5322b_NeverShowsMoreThanMain).

// stage5322b is the stage: camelCase *Token assignments, then every
// name-based rule again with PowerShell's quotes in its separator.
func stage5322b(s string) string { return hidePowerShellQuoted(hideCamelTokens(s)) }

// powerShellQuote is how a quote is written inside a quoted PowerShell
// string: a backtick before it, or the quote doubled. The backtick may carry
// backslashes of its own: in bash, pwsh -Command "…" needs both characters
// escaped (\`\").
const powerShellQuote = "(?:[\\\\`]*`[\\\\`]*['\"]|\"\"|'')"

// camelToken is an assignment to a name that ends in a camelCase "Token"
// (accessToken, RefreshToken, githubAccessToken, _authToken, nextPageToken),
// tried at each "Token" that a letter or digit stands before
// (hideCamelTokens). The name patterns' `(?:\b|_)token` needs a boundary
// there, so they read access_token and not accessToken.
//
// The separators are the ones the snake_case names are read with, in the
// early stage (plain) and in this file's and late5322.go's rules (escaped
// quotes, := and ?=, PowerShell's quotes). A flag and its value as two words
// (--access-token <v>) is not read for them, so it is not read here.
//
// The value is the token pattern's, 12 credential characters or more, and it
// must also look like a credential: credentialLike, as for a *KEY name, and
// not identifierLike. That is stricter than for access_token, because a
// camelCase name mostly stands in source code, where what follows it is
// another name: `accessToken: response.data.accessToken`,
// `cancellationToken: CancellationToken`.
//
// Case matters: maxTokens, tokenCount and accesstoken are not read.
var camelToken = regexp.MustCompile(`^Token(?:` + camelQuote + `)?\s*(?::=|\?=|[=:])\s*(?:` + camelQuote + `)?([A-Za-z0-9_.~+/=-]{12,})`)

// camelQuote is a quote in any spelling a rule of this package reads: plain,
// escaped with a backslash, or PowerShell's.
const camelQuote = `\\*['"]|` + powerShellQuote

// hideCamelTokens replaces each credential camelToken finds in s. Only the
// value goes; the name and the separator stay.
func hideCamelTokens(s string) string {
	var b strings.Builder
	pos, from := 0, 0
	for {
		i := strings.Index(s[from:], "Token")
		if i < 0 {
			break
		}
		i += from
		from = i + len("Token")
		if i == 0 || !isAlnum(s[i-1]) || !assignmentAhead(s, from) {
			continue
		}
		loc := camelToken.FindStringSubmatchIndex(s[i:])
		if loc == nil {
			continue
		}
		vs, ve := i+loc[2], i+loc[3]
		from = ve
		v := s[vs:ve]
		if !credentialLike(v) || identifierLike(v, strings.HasPrefix(s[ve:], "(")) || followsEmptyString(s, vs) {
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

// assignmentAhead reports whether camelToken's separator can start at i: an
// operator after quotes and their escapes, then spaces. It is a cheap superset
// that keeps the pattern off a text that only says "Token" often.
func assignmentAhead(s string, i int) bool {
	for i < len(s) && strings.IndexByte("\\`'\"", s[i]) >= 0 {
		i++
	}
	for i < len(s) && strings.IndexByte(" \t\n\f\r", s[i]) >= 0 {
		i++
	}
	return i < len(s) && strings.IndexByte("=:?", s[i]) >= 0
}

func isAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

// identifierLike reports whether v reads as names from source code or words
// joined by separators (refreshTokenValue, process.env.ACCESS_TOKEN,
// secrets/Prod/ApiToken) rather than as generated characters.
//
// It splits v into words, at a separator and where a camelCase word starts,
// and asks for an average of four letters a word. In random mixed-case
// letters a word starts about every third letter. Where a separator stands, a
// call follows or the value itself ends in Token, three letters on average
// will do (process.env.X, X-CSRF-Token, nextJSXTagToken). A member of an
// object, a call and a name that ends in Token may hold up to two digits
// (cfg.auth0.token, fetchTokenV2(ctx), oauth2AccessToken); any other value
// with a digit is not a name.
func identifierLike(v string, called bool) bool {
	letters, words, digits := 0, 0, 0
	named := called || strings.HasSuffix(v, "Token")
	separated := named
	start := true // the next letter starts a word
	for i := 0; i < len(v); i++ {
		c := v[i]
		upper, lower := 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z'
		switch {
		case upper || lower:
			letters++
			if start || (upper && isLower(v[i-1])) || (lower && i >= 2 && isUpper(v[i-1]) && isUpper(v[i-2])) {
				words++
			}
			start = false
		case '0' <= c && c <= '9':
			digits++
		case c == '.' || c == '_' || c == '-' || c == '/':
			start, separated = true, true
		default:
			return false
		}
	}
	if digits > 0 && (digits > 2 || !(named || strings.Contains(v, "."))) {
		return false
	}
	perWord := 4
	if separated {
		perWord = 3
	}
	return words > 0 && letters >= perWord*words
}

func isLower(c byte) bool { return 'a' <= c && c <= 'z' }
func isUpper(c byte) bool { return 'A' <= c && c <= 'Z' }

// followsEmptyString reports whether the value at vs is not one: a doubled
// quote stands before it and it starts with what follows an empty string in
// code, as in {password:"",user:name} or password=""+read(). Only
// PowerShell's quotes put a doubled quote there.
func followsEmptyString(s string, vs int) bool {
	return vs >= 2 && (s[vs-2:vs] == `""` || s[vs-2:vs] == "''") && strings.IndexByte(`,;)}]|&+?:`, s[vs]) >= 0
}

// powerShellSeparator is an assignment separator with a PowerShell quote on
// at least one side: closing the name ({`"api_key`":`"<v>`"}) or opening the
// value (TOKEN=`"<v>`"). The separators the earlier stages read hold none, so
// where they decide, these rules add nothing.
const powerShellSeparator = `(?:` + powerShellQuote + `\s*(?::=|\?=|[=:])\s*(?:` + powerShellQuote + `|\\*['"])?|(?:\\*['"])?\s*(?::=|\?=|[=:])\s*` + powerShellQuote + `)`

// powerShellRules are late5322.go's rules, one per name-based pattern, with
// powerShellSeparator in place of escapedSeparator: the same names, the same
// value tests.
var powerShellRules = compileRules(escapedRuleSpecs, powerShellSeparator, "\\`")

// hidePowerShellQuoted applies powerShellRules to s.
func hidePowerShellQuoted(s string) string {
	if !strings.Contains(s, "`") && !strings.Contains(s, `""`) && !strings.Contains(s, "''") {
		return s
	}
	return hideAt(powerShellRules, powerShellStarts, s)
}

// powerShellStarts returns, in order, every position at which a name can end
// and powerShellSeparator start: where a PowerShell quote starts, and, where
// one follows an operator, before the operator, the quote and the spaces in
// front of it. It is separatorStarts for the other set of quotes.
func powerShellStarts(s string) []int {
	var ends []int
	// Every name ends in an ASCII letter, never in one of the two runes (?i)
	// folds onto k and s.
	add := func(e int) {
		if e > 0 && (isUpper(s[e-1]) || isLower(s[e-1])) {
			ends = append(ends, e)
		}
	}
	for i := 1; i < len(s); i++ {
		if s[i] != '"' && s[i] != '\'' {
			continue
		}
		b := i
		if s[i-1] == s[i] {
			b = i - 1
		} else {
			for b > 0 && (s[b-1] == '`' || s[b-1] == '\\') {
				b--
			}
			if !strings.Contains(s[b:i], "`") {
				continue
			}
		}
		add(b)
		j := spaceBack(s, b)
		if j == 0 || (s[j-1] != '=' && s[j-1] != ':') {
			continue
		}
		op := j - 1
		if s[op] == '=' && op > 0 && (s[op-1] == ':' || s[op-1] == '?') {
			op--
		}
		e := spaceBack(s, op)
		if q := quoteBack(s, e); q < e {
			for e = q; e > 0 && s[e-1] == '\\'; e-- {
			}
		}
		add(e)
	}
	return sortedUnique(ends)
}

// lateNamedTokens is lateNamed's walk for the names it does not read:
//
//   - a name and its value in sibling fields spelt Key and Value, or Name and
//     Value, capitalised or not (the AWS and .NET shape of a set-variable
//     call), and any of them with a camelCase *Token name;
//   - a camelCase *Token key above an object, {"accessToken": {"value": …}}.
//
// It is a walk of its own, over lateNamed's result, and only ever replaces a
// string with the placeholder. One walk that carried both kinds of parent key
// would show more than main: under {"host_key": {"accessToken": {…}}} the
// nearer key would replace the one main judges by.
func lateNamedTokens(args map[string]interface{}, parent string) map[string]interface{} {
	if args == nil {
		return nil
	}
	out := make(map[string]interface{}, len(args))
	for k, v := range args {
		out[k] = lateNamedTokenValue(k, v, parent)
	}
	for _, nk := range []string{"key", "Key", "name", "Name"} {
		name, _ := args[nk].(string)
		if name == "" {
			continue
		}
		for _, vk := range []string{"value", "Value"} {
			if s, ok := out[vk].(string); ok {
				s = assignedValue(hideEscapedNames, name, s)
				out[vk] = assignedValue(hideCamelTokens, name, s)
			}
		}
	}
	return out
}

func lateNamedTokenValue(k string, v interface{}, parent string) interface{} {
	switch t := v.(type) {
	case string:
		if parent != "" {
			return assignedValue(hideCamelTokens, parent, t)
		}
		return t
	case map[string]interface{}:
		if assignedValue(hideCamelTokens, k, credentialProbe) == redactedPlaceholder {
			parent = k
		}
		return lateNamedTokens(t, parent)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = lateNamedTokenValue(k, e, parent)
		}
		return out
	default:
		return v
	}
}
