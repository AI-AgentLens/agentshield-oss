package placeholder

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPlainReference_Names(t *testing.T) {
	rows := []struct {
		v    string
		want bool
	}{
		{"$ANTHROPIC_API_KEY", true},
		{"${ANTHROPIC_API_KEY}", true},
		{"${env:ANTHROPIC_API_KEY}", true},
		{"${input:perplexity-key}", true},
		{"${github_token}", true},
		{"${TOKEN}", true},
		{"$_MY_SECRET", true},
		{"${AWS_SECRET_ACCESS_KEY}", true},
		{"${OAUTH2_CLIENT_SECRET}", true},
		{"${E2E_2FA_SEED}", true},
		{"${DB_PASSWORD_2024}", true},
		{"${" + strings.Repeat("a", 16) + "}", true},
		{"$A_" + strings.Repeat("B", 16), true},
		{"${ANTHROPIC_API_KEY:-}", true}, // an empty default holds no text (#5595)
		{"${ANTHROPIC_API_KEY-}", true},
		{"${github_token:-}", true},

		// A form that is not on the list.
		{"$ANTHROPIC_API_KEY ", false},
		{"$ANTHROPIC_API_KEY\n", false},
		{"\n${ANTHROPIC_API_KEY}", false},
		{"${ANTHROPIC_API_KEY:-x}", false},
		{"${ANTHROPIC_API_KEY-x}", false},
		{"${ANTHROPIC_API_KEY:- }", false},
		{"${ANTHROPIC_API_KEY:}", false},
		{"${ANTHROPIC_API_KEY:=}", false},
		{"${ANTHROPIC_API_KEY:+}", false},
		{"${ANTHROPIC_API_KEY:?}", false},
		{"${ANTHROPIC_API_KEY--}", false},
		{"${ANTHROPIC_API_KEY::-}", false},
		{"${env:ANTHROPIC_API_KEY:-}", false},
		{"${input:perplexity-key:-}", false},
		{"${input:perplexity_key:-}", false},
		{"${ANTHROPIC_API_KEY:-", false},
		{"$ANTHROPIC_API_KEY:-", false},
		{"${env:ANTHROPIC_API_KEY:-x}", false},
		{"${ANTHROPIC-KEY}", false},     // '-' is a default operator here
		{"${env:ANTHROPIC-KEY}", false}, // and here
		{"${ENV:ANTHROPIC_API_KEY}", false},
		{"${{ANTHROPIC_API_KEY}}", false},
		{"$(ANTHROPIC_API_KEY)", false},
		{"%ANTHROPIC_API_KEY%", false},
		{"${}", false},
		{"${_}", false},
		{"$", false},
		{"${1ST_KEY}", false},

		// $NAME is upper case and at least two words.
		{"$ANTHROPICKEY", false},
		{"$anthropic_key", false},
		{"$A", false},

		// A name that is not shaped like one.
		{"${anthropicApiKey}", false}, // camel case: kept, see ADR-038
		{"${Anthropic_Key}", false},
		{"${anthropicApiKey:-}", false}, // the name rule holds with a default too
		{"${KEY12345-}", false},
		{"${" + strings.Repeat("a", 17) + "}", false},
		{"$A_" + strings.Repeat("B", 17), false},
		{"${KEY12345}", false},
		{"${S3CRET_KEY}", false},
		{"${K8S_S3_E2E_KEY}", false}, // three words with digits
		{"${" + strings.Repeat("ab_", 21) + "a}", true},
		{"${" + strings.Repeat("ab_", 21) + "ab}", false}, // 65 characters
	}
	for _, r := range rows {
		if got := plainReference(r.v); got != r.want {
			t.Errorf("plainReference(%q) = %v, want %v", r.v, got, r.want)
		}
	}
}

// A generated key is not a name. 200,000 random bodies per alphabet, each
// wrapped in the most permissive form. Lengths start at 20: every vendor key
// and every body floor of the rules that name a vendor is at least that long.
func TestPlainReference_RandomKeysAreNotNames(t *testing.T) {
	const upper, lower, digit = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
	rng := rand.New(rand.NewSource(5562))
	for name, alphabet := range map[string]string{
		"base62":     upper + lower + digit,
		"base64url":  upper + lower + digit + "-_",
		"base32":     upper + "234567",
		"base36":     lower + digit,
		"upper-36":   upper + digit,
		"hex":        digit + "abcdef",
		"hex-upper":  digit + "ABCDEF",
		"lower-only": lower,
	} {
		const n = 200_000
		read := 0
		for i := 0; i < n; i++ {
			b := make([]byte, 20+rng.Intn(29))
			for j := range b {
				b[j] = alphabet[rng.Intn(len(alphabet))]
			}
			if plainReference("${input:" + string(b) + "}") {
				read++
			}
		}
		t.Logf("%s: %d of %d random keys read as a name", name, read, n)
		// The budget is one in 10,000.
		if read > n/10_000 {
			t.Errorf("%s: %d of %d random keys read as a name", name, read, n)
		}
	}
	// Control: the same call accepts a real name.
	if !plainReference("${input:anthropic-api-key}") {
		t.Fatal("control: a name is refused, the counts above prove nothing")
	}
}

func TestValueEnds(t *testing.T) {
	rows := []struct {
		rest string
		want bool
	}{
		{"", true},
		{" \t ", true},
		{"\n", true},
		{" \r\n\n", true},
		{"}", true},
		{"]", true},
		{" }", true},
		{"\n  }", true},
		{"\r\n]", true},
		{",\n}", true}, // trailing comma
		{", ]", true},
		{", \"b\": \"c\"", true},
		{" , 'b' : 1", true},
		{",\n  b: 1", true},
		{",b=1", true},
		{", \"$schema\": 1", true},
		{"\nport: 1", true},
		{"\r\nPORT=1", true},
		{",\n\n  \"b-c.d\": 1", true},
		{"\n, \"b\": 1", false}, // a comma that opens the next line: harmless, and refused

		// Text joined to the value.
		{"tail", false},
		{"-tail", false},
		{"$OTHER", false},
		{"/tail", false},
		{"\\", false},
		{"\"tail\"", false},
		{"'tail'", false},
		{"`tail`", false},
		{"\"", false},
		{"',tail'", false},
		{"\"}tail\"", false},
		{"'\nb: 1", false},
		// The next literal, by any joiner, on this line or the next.
		{" \"next\"", false},
		{" + \"next\"", false},
		{" + `next`", false},
		{" || `next`", false},
		{" or \"next\"", false},
		{" \\\n  \"next\"", false},
		{"\n\"next\"", false},
		{"\n  r\"next\"", false},
		{"\n  or \"next\"", false},
		{"\n  << \"next\"", false},
		{"\n  if x else \"next\"", false},
		{", \"next\"", false},
		// Without a comma, a quoted name on the next line can be the rest of the
		// value: Python and C join the two strings and read the ':' afterwards.
		{"\n  \"b-c.d\": 1", false},
		{"\n'next' : 0", false},
		{"\r\n\"next\" = 0", false},
		// Only a comma separates, and only ':' or '=' follows a name.
		{"; b: 1", false},
		{": b: 1", false},
		{"+ b: 1", false},
		{"; \"b\": 1", false},
		{", b + 1", false},
		{", \"b\" + 1", false},
		{", 1b: 1", false},
		{"\n1b: 1", false},
		{", 'b c': 1", false},
		{",tail", false},
		{", tail", false},
		{",", false},
		{"\r+ \"next\"", false},
		{"\rb: 1", false}, // a bare carriage return is not a line break here
		{"\v}", false},
		{"\u00a0}", false},
		// A comment can stand between the value and the next literal.
		{" # c\nb: 1", false},
		{"\n# c\nb: 1", false},
		{" // c\n}", false},
		{"\n/* c */ b: 1", false},
		// Harmless, and refused: not one of the texts named above.
		{")", false},
		{";", false},
		{" run app\n", false},
		{"\nexport B=1", false},
		{"\n[section]", false},
		{"\n\"a b\": 1", false},
	}
	for _, r := range rows {
		if got := valueEnds(r.rest); got != r.want {
			t.Errorf("valueEnds(%q) = %v, want %v", r.rest, got, r.want)
		}
	}
	// Every other byte directly after the quote, or first on the next line,
	// is refused: the accepted ones are named, not the refused ones.
	for b := 0; b < 256; b++ {
		c := string([]byte{byte(b)})
		if got, want := valueEnds(c+"next\""), c == "}" || c == "]"; got != want {
			t.Errorf("valueEnds(%q...) = %v, want %v", c, got, want)
		}
		if got, want := valueEnds("\n"+c+" \"next\""), c == "}" || c == "]"; got != want {
			t.Errorf("valueEnds(newline, %q...) = %v, want %v", c, got, want)
		}
	}
}

// Only a group that is a whole quoted value reads as a reference: a group cut
// out of a longer value, or not quoted, does not.
func TestClassify_ReferenceNeedsTheWholeQuotedValue(t *testing.T) {
	const ref = "${ANTHROPIC_API_KEY}"
	quoted := NewCapture(regexp.MustCompile(`key=["'](?P<body>[^"']{12,})["']`), "body")
	loose := NewCapture(regexp.MustCompile(`key=["']?(?P<body>[^"'\s]{12,20})`), "body")
	spaced := NewCapture(regexp.MustCompile(`key:\s(?P<body>[^"'\s]{12,})\s`), "body")
	rows := []struct {
		name   string
		c      *Capture
		s      string
		keyMat bool
	}{
		{"whole", quoted, `key="` + ref + `"`, false},
		{"mismatched-quotes", quoted, `key="` + ref + `' `, true},
		{"unquoted", loose, "key=" + ref + " ", true},
		{"same-byte-on-both-sides-but-no-quote", spaced, "key: " + ref + " ", true},
		{"cut-short", loose, `key="` + ref + `tail"`, true},
		{"at-the-end-of-text", loose, `key="` + ref, true},
	}
	for _, r := range rows {
		m, k := r.c.Classify(r.s, nil)
		if !m || k != r.keyMat {
			t.Errorf("%s: Classify = (%v, %v), want (true, %v)", r.name, m, k, r.keyMat)
		}
	}
}

// valueEnds reads each byte after a value a bounded number of times, so many
// references on one long line stay linear.
func TestClassify_ManyReferencesStayLinear(t *testing.T) {
	c := NewCapture(regexp.MustCompile(`key=["'](?P<body>[^"']{12,})["']`), "body")
	run := func(n int) time.Duration {
		s := strings.Repeat(`key="${ANTHROPIC_API_KEY}",`+strings.Repeat(" ", 40), n)
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			c.Classify(s, nil)
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	// 8 times the text; quadratic would be 64 times the time.
	if small, big := run(500), run(4000); big > 32*small {
		t.Errorf("500 values: %v, 4000 values: %v", small, big)
	}
}
