package analyzer

import (
	"sort"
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

// A group that spans lines (JSON or code in a here-document reads as one)
// gives an alternative with fewer lines than its base, so lines cannot be
// paired by index (#5417). seamForm pairs them by text: each line of the
// alternative is matched to a line of the base, and a seam is a place where
// two neighbouring lines of the alternative are not neighbours in the base.
// A stretch without a seam stands in the base character for character, so:
//
//   - if the rule's regex does not match the base, a match on the alternative
//     reads across a seam;
//   - the pattern's lineReach bounds how many non-blank lines the match covers
//     on either side of it.
//
// A window of that many lines around every seam therefore holds every match,
// with no residual, unlike windowContext's fixed one line. A pattern with no
// bound keeps the whole-text test. How well the lines are paired decides only
// how many seams there are, never whether the answer is right.
type seamForm struct {
	form string
	// spans[k][r] is the window of seam k for a reach of r, as offsets in form.
	spans   [][maxLineReach + 1]textSpan
	windows [maxLineReach + 1][]string // cut on first use
}

type textSpan struct{ lo, hi int }

// maxSeams is how many seams are worth windows. A brace group leaves two or
// three; a text built to leave thousands keeps the whole-text test, so the
// bookkeeping stays small whatever the text.
const maxSeams = 64

// minSeamText is the shortest alternative, in bytes, worth windows: reading
// the reach of every rule's pattern costs about 10 ms, more than testing a
// short text whole. It changes the cost only, never the answer.
const minSeamText = 4096

// lineIndex maps each line of a text to the places it stands, in order.
func lineIndex(lines []string) map[string][]int {
	at := make(map[string][]int, len(lines))
	for i, l := range lines {
		at[l] = append(at[l], i)
	}
	return at
}

// newSeamForm finds the seams of form against base, whose lineIndex is at. It
// returns nil past maxSeams.
func newSeamForm(form string, base []string, at map[string][]int) *seamForm {
	lines := strings.Split(form, "\n")
	// A seam s stands between lines s-1 and s: 0 is the start of the text and
	// len(lines) its end.
	seams := make([]int, 0, maxSeams)
	next := 0 // the base line that would continue the current stretch; -1 after a line the base does not have
	from := 0 // where to look for the next stretch: an alternative mostly drops text
	for i, l := range lines {
		if next >= 0 && next < len(base) && base[next] == l {
			next++
			from = next
			continue
		}
		if len(seams) == maxSeams {
			return nil
		}
		seams = append(seams, i)
		places := at[l]
		if len(places) == 0 {
			next = -1
			continue
		}
		k := sort.SearchInts(places, from)
		if k == len(places) {
			k = 0
		}
		next = places[k] + 1
		from = next
	}
	if next != len(base) {
		seams = append(seams, len(lines))
	}

	starts := make([]int, len(lines)+1) // offset of each line, and one past the last
	before := make([]int, len(lines)+1) // how many non-blank lines stand before each line
	var filled []int                    // the non-blank lines
	for i, l := range lines {
		starts[i+1] = starts[i] + len(l) + 1
		before[i+1] = before[i]
		if strings.TrimSpace(l) != "" {
			before[i+1]++
			filled = append(filled, i)
		}
	}
	f := &seamForm{form: form, spans: make([][maxLineReach + 1]textSpan, len(seams))}
	for k, s := range seams {
		for reach := range f.spans[k] {
			// The line on each side of the seam, reach non-blank lines past
			// it, and every blank line up to the next non-blank one.
			first, last := 0, len(lines)-1
			if s > 0 {
				if n := before[s-1] - reach - 1; n >= 0 {
					first = filled[n] + 1
				}
			}
			if s < len(lines) {
				if n := before[s+1] + reach; n < len(filled) {
					last = filled[n] - 1
				}
			}
			// One character past the newline at each edge, as changedWindows keeps.
			w := textSpan{starts[first], starts[last+1] - 1}
			if first > 0 {
				_, n := utf8.DecodeLastRuneInString(lines[first-1])
				w.lo -= n + 1
			}
			if last < len(lines)-1 {
				_, n := utf8.DecodeRuneInString(lines[last+1])
				w.hi += n + 1
			}
			f.spans[k][reach] = w
		}
	}
	return f
}

// around returns the text around every seam, widened by reach non-blank lines
// on each side and joined where two windows meet.
func (f *seamForm) around(reach int) []string {
	if f.windows[reach] != nil || len(f.spans) == 0 {
		return f.windows[reach]
	}
	var out []string
	cur := f.spans[0][reach]
	for _, spans := range f.spans[1:] {
		if w := spans[reach]; w.lo <= cur.hi {
			cur.hi = max(cur.hi, w.hi)
		} else {
			out = append(out, f.form[cur.lo:cur.hi])
			cur = w
		}
	}
	f.windows[reach] = append(out, f.form[cur.lo:cur.hi])
	return f.windows[reach]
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

// onWholeAlternative, when set, is told each time a rule is tested on the
// whole text of an alternative that has a base. Only tests set it, to count.
var onWholeAlternative func()

// SetWholeTextAlternativesForTest sets wholeTextAlternatives and returns a
// function that restores it, for tests in other packages (the policy
// package's equivalence test runs the whole engine).
func SetWholeTextAlternativesForTest(on bool) (restore func()) {
	prev := wholeTextAlternatives
	wholeTextAlternatives = on
	return func() { wholeTextAlternatives = prev }
}
