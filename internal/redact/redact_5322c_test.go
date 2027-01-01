package redact

import (
	"encoding/base64"
	"math/rand/v2"
	"strings"
	"testing"
)

const alnum5322c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func run5322c(r *rand.Rand, alpha string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.IntN(len(alpha))]
	}
	return string(b)
}

// longKeys5322c are keys whose current format is longer than the early pattern
// for their prefix reads, or holds a character it stops at.
func longKeys5322c(r *rand.Rand) map[string]string {
	seg := func(n int) string { return run5322c(r, alnum5322c+"_-", n-1) + "Q" }
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"123456","exp":4102444800}`)) + "." + seg(300)
	return map[string]string{
		"stripe live":           "sk_live_" + "51" + run5322c(r, alnum5322c, 97),
		"stripe restricted":     "rk_live_" + "51" + run5322c(r, alnum5322c, 97),
		"github long personal":  "ghp_" + run5322c(r, alnum5322c, 80),
		"github app":            "ghs_" + "123456_" + jwt,
		"openai service":        "sk-" + "svcacct-" + run5322c(r, alnum5322c, 30) + "_" + seg(60) + "-" + seg(40),
		"openai admin":          "sk-" + "admin-" + run5322c(r, alnum5322c, 24) + "-" + seg(60) + "_" + seg(40),
		"other provider's key":  "sk-" + run5322c(r, alnum5322c, 24) + "-" + seg(40),
		"slack with a dot tail": "xoxb-" + run5322c(r, "123456789", 11) + "-" + run5322c(r, "123456789", 11) + "-" + run5322c(r, alnum5322c, 24),
	}
}

// longestShown is the longest run of key that out still holds.
func longestShown(key, out string) int {
	best := 0
	for i := range key {
		for best < len(key)-i && strings.Contains(out, key[i:i+best+1]) {
			best++
		}
	}
	return best
}

// TestRedact_WholeKey_5322: a key is hidden to its end. The early patterns read
// a fixed length for some prefixes, and a name pattern stops at a dot, so the
// record held "[REDACTED]" with most of the key behind it.
func TestRedact_WholeKey_5322(t *testing.T) {
	r := rand.New(rand.NewPCG(5322, 3))
	for i := 0; i < 50; i++ {
		for name, key := range longKeys5322c(r) {
			for _, form := range []string{
				"curl https://api.zz5322.invalid/v1/x -u KEY:",
				`curl -d "x=1" -H "X-Zz: KEY" https://api.zz5322.invalid`,
				"echo KEY | pbcopy",
				"GITHUB_TOKEN=KEY gh api user",
				`{"note":"KEY"}`,
				"https://x-access-token:KEY@github.com/o/r.git",
			} {
				in := strings.ReplaceAll(form, "KEY", key)
				if n := longestShown(key, Redact(in)); n > 11 {
					t.Errorf("%s in %q: %d of %d characters shown", name, form, n, len(key))
				}
				if n := longestShown(key, strings.Join(RedactArgs(strings.Fields(in)), " ")); n > 11 {
					t.Errorf("%s in %q, as arguments: %d of %d characters shown", name, form, n, len(key))
				}
				args := RedactArguments(map[string]interface{}{"zz": in})
				if s, _ := args["zz"].(string); longestShown(key, s) > 11 {
					t.Errorf("%s in %q, as a tool argument: shown", name, form)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
}
