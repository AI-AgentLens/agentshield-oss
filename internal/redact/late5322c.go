package redact

import (
	"regexp"
	"strings"
)

// keyTail is the rest of a key whose start an earlier pattern hid (#5322 item
// 3). Some early patterns read a fixed number of characters after a prefix
// (a Stripe live key is about 107 long, the pattern takes 32), some stop at a
// "-" or "_" inside the key (OpenAI's service-account and admin keys), and a
// name pattern stops at the dots of the token it names (GitHub's app tokens).
// The rest then stood in the record right behind the placeholder.
//
// The two arms are a run of credential characters and the remaining segments
// of a JWT. The run is hidden only when it holds upper- and lowercase letters
// both: a user:password@ in a URL is hidden up to its "@", and the host behind
// it, which the record should keep, is lowercase.
var keyTail = prescanned([]*regexp.Regexp{
	regexp.MustCompile(`\[REDACTED\](?:[A-Za-z0-9_-]{12,}|\.eyJ[A-Za-z0-9_.-]{8,})`),
})[0]

// stage5322c hides key tails. It is the last stage, so it sees every
// placeholder, and it only replaces text the stages before it left visible.
func stage5322c(s string) string {
	var b strings.Builder
	pos := 0
	for _, loc := range keyTail.FindAllStringIndex(s, -1) {
		start := loc[0] + len(redactedPlaceholder)
		tail := s[start:loc[1]]
		if tail[0] != '.' && (strings.ToLower(tail) == tail || strings.ToUpper(tail) == tail) {
			continue
		}
		b.WriteString(s[pos:start])
		pos = loc[1]
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}
