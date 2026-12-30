package analyzer_test

import (
	"math/rand"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/AI-AgentLens/agentshield/internal/regexlit"
)

// drawMatch writes a text the parsed pattern is likely to match: every letter
// of a (?i) literal comes from its whole fold orbit, so s may be U+017F and k
// U+212A, and an invalid UTF-8 byte stands in where the pattern takes any
// character. Anchors and word boundaries write nothing, so the caller checks
// the draw against the regexp.
func drawMatch(rng *rand.Rand, re *syntax.Regexp, sb *strings.Builder) {
	repeat := func(low, spread int) {
		for n := low + rng.Intn(spread+1); n > 0; n-- {
			drawMatch(rng, re.Sub[0], sb)
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				for n := rng.Intn(3); n > 0; n-- {
					r = unicode.SimpleFold(r)
				}
			}
			sb.WriteRune(r)
		}
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return
		}
		i := 2 * rng.Intn(len(re.Rune)/2)
		lo, hi := re.Rune[i], re.Rune[i+1]
		if lo <= utf8.RuneError && utf8.RuneError <= hi && rng.Intn(2) == 0 {
			sb.WriteByte(0xff)
			return
		}
		sb.WriteRune(lo + rune(rng.Intn(int(min(hi-lo, 60))+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		sb.WriteString([]string{"a", " ", "\u017f", "\u212a", "\xff"}[rng.Intn(5)])
	case syntax.OpStar, syntax.OpQuest:
		repeat(0, 1)
	case syntax.OpPlus:
		repeat(1, 1)
	case syntax.OpRepeat:
		repeat(re.Min, min(1, max(re.Max-re.Min, 0)))
	case syntax.OpCapture, syntax.OpConcat:
		for _, sub := range re.Sub {
			drawMatch(rng, sub, sb)
		}
	case syntax.OpAlternate:
		drawMatch(rng, re.Sub[rng.Intn(len(re.Sub))], sb)
	}
}

// TestRegexLitExactMissesNoMatch: MatchStringExact says no only where the bare
// regexp has no match. The analyzer's windows skip a rule on that answer
// (ADR-007). Every shipped pattern with a prescan is asked about texts drawn
// from the pattern itself, odd fold runes and invalid UTF-8 included.
//
// The control is MatchString on the same texts: it must miss some, or the
// draws would not reach the case the method exists for.
func TestRegexLitExactMissesNoMatch(t *testing.T) {
	t.Parallel()

	// SHIELD_REGEXLIT_DRAWS raises the texts per pattern for a run by hand.
	draws := 40
	if n, err := strconv.Atoi(os.Getenv("SHIELD_REGEXLIT_DRAWS")); err == nil {
		draws = n
	}
	owner := shippedCommandPatterns(t)
	patterns := make([]string, 0, len(owner))
	for p := range owner {
		patterns = append(patterns, p)
	}
	slices.Sort(patterns)
	rng := rand.New(rand.NewSource(5417))
	var asked, reached, matches, invalid, plainMisses int
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue // pack loader rejects these separately
		}
		m := regexlit.NewFromRegexp(re)
		if !m.HasPrescan() {
			continue // both methods are the regexp itself
		}
		tree, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		asked++
		before := matches
		for range draws {
			var sb strings.Builder
			drawMatch(rng, tree, &sb)
			text := sb.String()
			if !re.MatchString(text) {
				continue
			}
			matches++
			if !utf8.ValidString(text) {
				invalid++
			}
			if !m.MatchString(text) {
				plainMisses++
			}
			if !m.MatchStringExact(text) {
				t.Fatalf("rule %s: MatchStringExact misses a match\n  pattern:  %s\n  literals: %q\n  text:     %+q",
					owner[pattern], pattern, m.Literals(), text)
			}
		}
		if matches > before {
			reached++
		}
	}
	t.Logf("%d of %d prescanned patterns drew a match; %d matches, %d with invalid UTF-8, %d missed by MatchString",
		reached, asked, matches, invalid, plainMisses)
	assertProbeNotVacuous(t, "exact match: patterns that drew a match", reached, regexLitPrescanFloor)
	assertProbeNotVacuous(t, "exact match: matches with invalid UTF-8", invalid, 100)
	assertProbeNotVacuous(t, "exact match: matches MatchString misses", plainMisses, 100)
}
