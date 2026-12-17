package redact

import (
	"regexp"
	"strings"
)

// The #5306 stage: two shapes found in clear in stored audit records.
//
// It runs after #5294's stage, over its whole output (see lateStages), so it
// can only hide more than main.

// prefixRules are the stage's vendor-prefix patterns. Each is written without
// the \b they all start with, and they run as one regexp (prefixTokens): one
// pass over the text whatever their number. A match is hidden whole when it
// is credentialLike; an ASIA key ID is hidden as it is.
//
// literals is each rule's share of the required-literal prescan: every match
// of the rule holds one of them, case as written (the set regexlit derives
// for some, such as "test" for Stripe's, passes on most commands).
// TestLate5306_PrescanMatchesPlainRegexp checks each set.
var prefixRules = []struct {
	pattern  string
	literals []string
}{
	// Cloudflare's prefixed credentials, wherever they stand (a bare word, in a
	// script's string, after echo). Cloudflare documents each as "a distinct
	// prefix followed by 40 characters and a checksum":
	//   cfk_ Global API Key, cfut_ User API Token, cfat_ Account API Token, and
	//   cfoat_, the Wrangler OAuth access token ("starts with cfoat_"):
	//   https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/
	//   cfast_, an Access service token's Client Secret, "cfast_[40 alphanumeric
	//   characters][8-character checksum]":
	//   https://developers.cloudflare.com/changelog/post/2026-08-26-service-token-secret-format/
	// The body takes 20 or more characters, below the documented 40, so a token
	// cut short in a record goes too. The credential test keeps a branch or an
	// identifier that starts with a prefix (cfut_rename_for_new_tokens) readable.
	{`cf(?:k|ut|at|oat|ast)_[A-Za-z0-9_-]{20,}`, []string{"cfk_", "cfut_", "cfat_", "cfoat_", "cfast_"}},

	// Current formats of vendors the early stage already lists, that it misses
	// (#5306 checked each against the vendor's own page; tests in
	// redact_5306_test.go fail on main for every one).
	//
	// GitHub (https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github,
	// "GitHub's token formats"): github_pat_ is a fine-grained personal access
	// token, and from April 27, 2026 an installation token may take the
	// stateless form ghs_APPID_JWT, which the early ghs_ pattern (36
	// alphanumerics) does not match and whose JWT the #5294 pattern does not
	// see after the underscore.
	{`github_pat_[A-Za-z0-9_]{20,}`, []string{"github_pat_"}},
	{`ghs_[0-9]+_[A-Za-z0-9_.-]{20,}`, []string{"ghs_"}},
	// Slack (https://docs.slack.dev/authentication/tokens/): app-level tokens
	// "begin with xapp-", rotating app-level tokens with xoxe.xapp-, workflow
	// tokens with xwfp-. The early pattern knows only xox[baprs]-.
	{`(?:xapp|xwfp|xoxe\.xapp)-[A-Za-z0-9-]{20,}`, []string{"xapp-", "xwfp-"}},
	// Stripe (https://docs.stripe.com/keys): secret keys are sk_ or rk_, in a
	// sandbox sk_test_, and an organization's sk_org_live_ or sk_org_test_. The
	// early patterns know sk_live_ and rk_live_ only.
	{`[rs]k_(?:org_)?(?:live|test)_[0-9A-Za-z]{20,}`, []string{"k_live_", "k_test_", "k_org_"}},
	// AWS (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html,
	// "Understanding unique ID prefixes"): ASIA is a temporary (STS) access key
	// ID, as AKIA, which the early stage hides, is a long-term one. An ID is
	// uppercase letters and digits, often without a digit, so it is not held to
	// the credential test.
	{`ASIA[0-9A-Z]{16}\b`, []string{"ASIA"}},
}

// prefixTokensRe is prefixRules as one regexp; prefixTokens is it behind the
// union of their literals.
var prefixTokensRe, prefixTokens = func() (*regexp.Regexp, lateMatcher) {
	var alts, lits []string
	for _, r := range prefixRules {
		alts = append(alts, r.pattern)
		lits = append(lits, r.literals...)
	}
	re := regexp.MustCompile(`\b(?:` + strings.Join(alts, "|") + `)`)
	return re, prescanned([]*regexp.Regexp{re})[0].WithRequiredLiterals(lits, false)
}()

// hidePrefixTokens replaces each prefixTokens match that is a credential.
func hidePrefixTokens(s string) string {
	var b strings.Builder
	pos := 0
	for _, loc := range prefixTokens.FindAllStringIndex(s, -1) {
		if m := s[loc[0]:loc[1]]; !strings.HasPrefix(m, "ASIA") && !credentialLike(m) {
			continue
		}
		b.WriteString(s[pos:loc[0]])
		b.WriteString(redactedPlaceholder)
		pos = loc[1]
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

// stage5306 is the #5306 stage: vendor prefixes, then *KEY assignments.
func stage5306(s string) string { return hideKeyValues(hidePrefixTokens(s)) }

// credentialLike reports whether v, a run of credential characters, looks
// like a credential rather than a path or a name.
//
// A path holds "/" and "." (no base64, base64url, hex or JWT alphabet holds
// both) or starts with "~". Otherwise the value is a credential when it holds
// a digit, or upper- and lowercase letters both: a generated key does (a
// 20-character random base62 string holds neither with odds of about 1 in
// 10^7), while AWS_SECRET_ACCESS_KEY or user_session_prefs given as a value
// holds neither.
//
// It cannot tell a 40-character commit hash from a 40-character hex key, and
// it hides both: Cloudflare's legacy Global API Key is 37 to 45 lowercase hex
// characters (the token-formats page above), and an X-Auth-Key or
// CLOUDFLARE_KEY header or variable carries exactly that.
func credentialLike(v string) bool {
	if strings.HasPrefix(v, "~") || (strings.Contains(v, "/") && strings.Contains(v, ".")) {
		return false
	}
	var digit, upper, lower bool
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case '0' <= c && c <= '9':
			digit = true
		case 'A' <= c && c <= 'Z':
			upper = true
		case 'a' <= c && c <= 'z':
			lower = true
		}
	}
	return digit || (upper && lower)
}

// keyValue is the KEY rule: the value of an assignment whose name ends in KEY
// (HOST_KEY=…, AGENT_KEY="…", LICENSE_KEY: …, "host_key": "…", X-Auth-Key: …)
// when it is 20 or more credential characters and credentialLike. The names
// main knows (API_KEY, SECRET_KEY, …) are already hidden by the early stage.
// Only the value is hidden: the name and the separator stay, so the record
// still says what was set.
//
// What keeps readable text readable:
//   - the name ends in KEY right before the separator: SSH_KEY_PATH=…,
//     FOREIGN_KEY_CHECKS=0, API_KEY_FILE=… and --sort-key name do not match;
//   - the value is a run of 20 or more credential characters: PRIMARY_KEY=id
//     and KEY=value do not match;
//   - the value looks like a credential (credentialLike). On the repository's
//     test commands and tool calls (#5306 replay), main shows 15 values of 20+
//     credential characters under a *KEY name; without this test the rule hid
//     14 that are not secrets (paths, S3 object keys, a path traversal payload,
//     variable names and identifiers given as values), with it none, and it
//     still hides the one that is (an API key in a URL's key= parameter).
//
// It is anchored and tried at each "key" of a text (hideKeyValues), which
// finds what the unanchored pattern finds (TestLate5306_KeyScanMatchesRegexp)
// at the cost of a byte scan on a text with no assignment: unanchored and
// case-insensitive, the regexp walked a whole 256 KiB command that only said
// "key" somewhere.
var keyValue = regexp.MustCompile(`^(?i)key['"]?\s*[=:]\s*['"]?([A-Za-z0-9_.~+/=-]{20,})`)

// hideKeyValues replaces each credentialLike value keyValue finds in s.
func hideKeyValues(s string) string {
	var b strings.Builder
	pos, from := 0, 0
	for {
		i, end := indexKeyFold(s, from)
		if i < 0 {
			break
		}
		var loc []int
		if separatorAfter(s, end) {
			loc = keyValue.FindStringSubmatchIndex(s[i:])
		}
		if loc == nil {
			from = i + 1
			continue
		}
		if vs, ve := i+loc[2], i+loc[3]; credentialLike(s[vs:ve]) {
			b.WriteString(s[pos:vs])
			b.WriteString(redactedPlaceholder)
			pos = ve
		}
		from = i + loc[1]
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

// indexKeyFold returns the index of the first "key" at or after from, and
// the index just past it, in any case, the k also spelt as the Kelvin sign
// (U+212A), which Go's (?i) folds onto k; -1 if there is none. e and y fold
// onto no other rune.
func indexKeyFold(s string, from int) (int, int) {
	for j := from; j < len(s); j++ {
		n := 0
		switch c := s[j]; {
		case c == 'k' || c == 'K':
			n = 1
		case c == 0xE2 && strings.HasPrefix(s[j:], "\u212a"):
			n = 3
		default:
			continue
		}
		if j+n+1 < len(s) && s[j+n]|0x20 == 'e' && s[j+n+1]|0x20 == 'y' {
			return j, j + n + 2
		}
	}
	return -1, -1
}

// separatorAfter reports whether keyValue's separator, ['"]?\s*[=:], starts
// at i: a "key" not followed by one cannot start a match, and is passed over
// without running the regexp (a text that says "key" often costs a byte scan).
func separatorAfter(s string, i int) bool {
	if i < len(s) && (s[i] == '\'' || s[i] == '"') {
		i++
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\f' || s[i] == '\r') {
		i++
	}
	return i < len(s) && (s[i] == '=' || s[i] == ':')
}
