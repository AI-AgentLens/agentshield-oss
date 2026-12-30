package analyzer

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The args_any and args_none globs of an `action:` rule match the same on every
// OS: `*` stops at a slash (ADR-033). The first version compared with
// filepath.Match, so on Windows `*tool a*` matched a word with slashes in it,
// and only the Windows CI job saw that (PR #5563).
//
// goos is a parameter of the matcher, so this runs the Windows comparison on
// every OS. It does not show that the engine passes slashGlobs: off Windows both
// comparisons are the same, so that is policy.TestActionRule_Conformance on the
// Windows job.
func TestActionGlobs_StopAtASlashOnEveryOS(t *testing.T) {
	action, structural := StructuralRule{slashGlobs: true}, StructuralRule{}
	home := newHomeSpelling("/home/u")
	crossed := 0
	for _, c := range []struct {
		word, pattern string
		want          bool
	}{
		{`"cd /a/b/c && tool a"`, "*tool a*", false},
		{`"tool a"`, "*tool a*", true},
		{`/a/b/c.x`, "/a/*.x", false},
		{`/a/c.x`, "/a/*.x", true},
		{`/a/b`, "/a?b", false},
		{`$HOME/a/b/c.x`, "~/a/*.x", false},
		{`$HOME/a/c.x`, "~/a/*.x", true},
		{`/a/b/c.x`, "/a/**", true},
	} {
		match := func(rule StructuralRule, goos string) bool {
			return combineReadingsIf(true, true, func(r quoteReading) bool {
				return matchArgGlobHome(c.word, c.pattern, r, home, goos, rule.globOS(goos))
			})
		}
		for _, goos := range []string{"linux", "darwin", "windows"} {
			if got := match(action, goos); got != c.want {
				t.Errorf("%s: %s against %s = %v, want %v", goos, c.word, c.pattern, got, c.want)
			}
		}
		if got := match(structural, "linux"); got != c.want {
			t.Errorf("structural on linux: %s against %s = %v, want %v", c.word, c.pattern, got, c.want)
		}
		if match(structural, "windows") != c.want {
			crossed++
		}
	}
	// The control: a structural rule on Windows keeps main's comparison, where
	// the four rows with a slash under the wildcard match.
	if crossed != 4 {
		t.Errorf("a structural glob on Windows reads %d rows otherwise, want 4", crossed)
	}

	// A quoted native path is read in slash form as well, and there `*` stops at
	// its separators.
	for pattern, want := range map[string]bool{`C:/a/*.x`: false, `C:\a\*.x`: false, `C:/a/b/*.x`: true, `C:\a\b\*.x`: true} {
		if got := matchArgGlobHome(`"C:\a\b\c.x"`, pattern, readBash, home, "windows", action.globOS("windows")); got != want {
			t.Errorf("windows: a native path against %s = %v, want %v", pattern, got, want)
		}
	}
}

// The Windows readings of a word pattern (#5049), which the engine's own table
// (policy.TestActionRule_Conformance) can take on Windows only.
func TestWordSpellings_Windows(t *testing.T) {
	home := newHomeSpelling(`C:\Users\u`)
	for _, c := range []struct {
		raw  string
		r    quoteReading
		want string
	}{
		{`"C:\Users\v\.x"`, readBash, `C:/Users/v/.x`},
		{`"C:\Users\v\.x"`, readMain, `C:Usersv.x`},
		{`"C:\Users\$USER\.x"`, readBash, `C:/Users/$USER/.x`},
		{`"C:\Users\u\.x"`, readBash, `~/.x`},
		{`"C:\Users\u\a\$N\.x"`, readBash, `~/a/$N/.x`},
		{`"$HOME\.x"`, readBash, `$HOME/.x`},
		{`"$HOME/.x"`, readBash, `~/.x`},
	} {
		if got := wordSpellings(c.raw, c.r, home, "windows"); !slices.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q among them", c.raw, got, c.want)
		}
	}
}

// TestWordSpellings_KeepWhatArgsAnyReads: a word pattern may see more
// spellings than args_any, never fewer, on every word of the corpus. A
// spelling that replaced the word instead of joining it would be a silent miss.
func TestWordSpellings_KeepWhatArgsAnyReads(t *testing.T) {
	home := newHomeSpelling("/home/u")
	words, more := 0, 0
	for _, tc := range testdata.AllTestCases() {
		for _, seg := range allSegments(shellparse.Parse(tc.Command, 2)) {
			for _, w := range seg.RawWords {
				words++
				got := wordSpellings(w, readMain, home, "linux")
				asGlobs := shellparse.DeglobPath(readMain.wordOn(w, "linux"))
				atHome := shellparse.DeglobPath(home.read(w, readMain, "linux"))
				// A word with a `$` keeps its quotes in the home reading of
				// args_any; here they are gone, which is the added spelling.
				if !slices.Contains(got, asGlobs) || (!strings.Contains(atHome, "$") && !slices.Contains(got, atHome)) {
					t.Fatalf("%s: %q lacks %q or %q", w, got, asGlobs, atHome)
				}
				if len(got) > 1 {
					more++
				}
			}
		}
	}
	// Measured 2026-12-23: 20191 words, 1848 with more than one spelling.
	if words < 10000 || more < 1000 {
		t.Errorf("only %d words, %d with a second spelling: the corpus or the parse is gone", words, more)
	}
	t.Logf("%d words, %d with more than one spelling", words, more)
}
