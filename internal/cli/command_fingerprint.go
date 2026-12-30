package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"time"
)

// A record that withholds its command because time ran out still says how
// long the command was and what its SHA-256 is (#5554, Gary 2026-12-23), so a
// reviewer can match it to a transcript later. No part of the text is kept.
//
// It is written for the two records that lose the command to the clock: the
// decision budget's answer (hookBudget.answerFailSafe, whatever made that
// answer withhold) and an evaluation's own record that could not be scrubbed
// before the harness timeout (hookBudget.withholdIfTooSlow). A record
// withheld for another reason, such as an unreadable policy file, is as before.

// fingerprintHashMinBytes is the shortest command whose hash is recorded. A
// hash can be tested against a guess, and a one-line command is easy to guess,
// so a shorter one records its length only. A record withheld because its
// text was too large to scrub starts at about 14 KiB on a 10 s harness; a
// short text is withheld only when the host ran late. The bound does not
// protect a long text that a reader already has except for one short secret:
// that reader can try each value of the secret.
const fingerprintHashMinBytes = 4 << 10

// fingerprintHashLimit bounds the hashing: it runs on the answer's tail, in
// the exit guard. SHA-256 takes about 1 ms per MiB with hardware support and
// a few ms without, and a withheld record skips a redaction that costs far
// more, so only a text of tens of MiB or a stalled host reaches the limit.
// Past it the length is recorded alone.
const fingerprintHashLimit = 50 * time.Millisecond

// commandFingerprint is the fingerprint of command, digits and hex only, or
// "" for an event with no command. The hash covers the exact bytes the hook
// decoded from the payload and evaluated. limit is fingerprintHashLimit.
func commandFingerprint(command string, limit time.Duration) string {
	if command == "" {
		return ""
	}
	sum := fmt.Sprintf("omitted (under %d bytes)", fingerprintHashMinBytes)
	if len(command) >= fingerprintHashMinBytes {
		if h, ok := sha256Within(command, limit); ok {
			sum = h
		} else {
			sum = fmt.Sprintf("omitted (took over %s)", limit)
		}
	}
	return fmt.Sprintf("command_bytes=%d; command_sha256=%s", len(command), sum)
}

// sha256Within is the hex SHA-256 of s, or false when it takes longer than
// limit. It reads the clock between chunks, so it overruns by one chunk.
func sha256Within(s string, limit time.Duration) (string, bool) {
	const chunk = 256 << 10
	h := sha256.New()
	for start := time.Now(); s != ""; {
		if time.Since(start) > limit {
			return "", false
		}
		n := min(chunk, len(s))
		_, _ = io.WriteString(h, s[:n]) // a hash never returns an error
		s = s[n:]
	}
	return hex.EncodeToString(h.Sum(nil)), true
}
