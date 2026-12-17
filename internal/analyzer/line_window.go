package analyzer

import (
	"strings"
	"unicode/utf8"
)

// ADR-007 (#5389): brace and glob alternatives are whole copies of the
// command that differ from a base text (the raw command, its dequoted form,
// its IFS-normalized form) on a few lines. Every text rule used to be run on
// every copy: on long scripts that was 17 to 55 times the text per rule and
// 84 to 96% of the match time. A test on the lines where the copy differs
// from its base answers what the test on the whole copy would:
//
//   - a match on the copy that touches no changed line reads only text the
//     copy shares with its base, so it is a match in the base too;
//   - so if the rule's regex does not match the base, a match on the copy
//     touches a changed line, and a window of the changed lines widened by
//     windowContext lines holds it unless it spans more newlines than that.
//
// When a changed line matches, the copy goes through the full test on the
// whole text as before (excludes, capture gates), so only the answer "this
// copy cannot fire" is ever taken from the window. A rule whose regex does
// match the base keeps the whole-text test: its exclude may read the copy
// differently.

// windowContext is how many lines on each side of a changed line the window
// keeps, counting non-blank lines only (blank lines in between are always
// taken). A rule whose regex can match no newline needs none; for any other
// rule, a match on the alternative that touches a changed line and reaches
// past more than this many non-blank lines beyond it is the one case the
// window can miss (ADR-007): it spans three or more commands.
const windowContext = 1

// changedWindows returns the stretches of form around the lines that differ
// from base at the same index, each widened by windowContext lines and joined
// with their newlines, and false when the two do not have the same number of
// lines (then the whole form is tested).
func changedWindows(form, base string) ([]string, bool) {
	fl := strings.Split(form, "\n")
	bl := strings.Split(base, "\n")
	if len(fl) != len(bl) {
		return nil, false
	}
	var out []string
	start, end := -1, -1
	// Each window keeps the real newline before its first line and after its
	// last: a regex may need it (a trailing `\s+` after the context line, a
	// literal `\n` before it), and it is the text the form has there, so it
	// can only turn a miss into a hit (Codex pass on ADR-007).
	flush := func() {
		if start >= 0 {
			w := strings.Join(fl[start:end+1], "\n")
			if start > 0 {
				prev := fl[start-1]
				_, n := utf8.DecodeLastRuneInString(prev)
				w = prev[len(prev)-n:] + "\n" + w
			}
			if end < len(fl)-1 {
				_, n := utf8.DecodeRuneInString(fl[end+1])
				w += "\n" + fl[end+1][:n]
			}
			out = append(out, w)
		}
	}
	for i := range fl {
		if fl[i] == bl[i] {
			continue
		}
		lo, hi := widen(fl, i, -1), widen(fl, i, +1)
		if start >= 0 && lo <= end+1 {
			end = max(end, hi)
			continue
		}
		flush()
		start, end = lo, hi
	}
	flush()
	return out, true
}

// widen walks from line i in direction dir past windowContext non-blank lines,
// taking every whitespace-only line it crosses: a `\s*` in a pattern crosses
// blank lines, and bash accepts them after `&&`, `||` and `|` (ADR-007 review
// pass 1: `test -x /de?/shm/run.sh &&<NL><NL>sh /dev/shm/run.sh`).
func widen(lines []string, i, dir int) int {
	j, left := i, windowContext
	for {
		k := j + dir
		if k < 0 || k >= len(lines) {
			return j
		}
		if strings.TrimSpace(lines[k]) != "" {
			if left == 0 {
				return j
			}
			left--
		}
		j = k
	}
}

// windowEligible reports whether a rule's match on a form is decided by its
// regex alone, so a window can stand in for the form when the regex misses
// both the base and the window: a regex rule with no exact or prefix form and
// no Unicode-separator fold (which tests a second, folded copy).
func windowEligible(r RegexRule) bool {
	return r.Regex != "" && r.Exact == "" && len(r.Prefixes) == 0 && !r.FoldSeparators
}

// wholeTextAlternatives switches the window off: every alternative is tested
// on its whole text, as before ADR-007. Only tests set it, to compare.
var wholeTextAlternatives bool

// SetWholeTextAlternativesForTest sets wholeTextAlternatives and returns a
// function that restores it, for tests in other packages (the policy
// package's equivalence test runs the whole engine).
func SetWholeTextAlternativesForTest(on bool) (restore func()) {
	prev := wholeTextAlternatives
	wholeTextAlternatives = on
	return func() { wholeTextAlternatives = prev }
}
