package analyzer

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/regexlit"
)

// NewRegexAnalyzerWithMatchers takes matchers its caller has compiled, so an
// engine build compiles each pattern once (#5389). These tests hold the two
// halves of that: a matcher filed under its own pattern is used as given, and
// one filed under another pattern is not, because a wrong matcher switches a
// rule off without an error.

func TestNewRegexAnalyzerWithMatchers_UsesTheGivenMatcher(t *testing.T) {
	const pat, excl = `^echo\s+hello`, `--dry-run`
	given := map[string]*regexlit.Matcher{}
	for _, p := range []string{pat, excl} {
		m, err := regexlit.Compile(p)
		if err != nil {
			t.Fatalf("setup: %q must compile: %v", p, err)
		}
		given[p] = m
	}
	rule := RegexRule{ID: "t-regex", Regex: pat, RegexExclude: excl, Decision: "BLOCK"}
	a := NewRegexAnalyzerWithMatchers([]RegexRule{rule}, given)

	for _, p := range []string{pat, excl} {
		if a.Matcher(p) != given[p] {
			t.Errorf("pattern %q: the analyzer compiled its own matcher; want the one it was given", p)
		}
	}
	// The shared matchers decide as compiled ones do.
	if !a.matchRegexRule("echo hello", rule) {
		t.Error("the rule must match a command its regex matches")
	}
	if a.matchRegexRule("echo hello --dry-run", rule) {
		t.Error("the rule must not match a command its exclude matches")
	}
}

func TestNewRegexAnalyzerWithMatchers_RefusesAMatcherFiledUnderAnotherPattern(t *testing.T) {
	const pat = `^echo\s+hello`
	wrong, err := regexlit.Compile(`^never-matches-anything-here$`)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	rule := RegexRule{ID: "t-regex", Regex: pat, Decision: "BLOCK"}
	a := NewRegexAnalyzerWithMatchers([]RegexRule{rule}, map[string]*regexlit.Matcher{pat: wrong})

	if a.Matcher(pat) == wrong {
		t.Fatal("the analyzer kept a matcher whose source is another pattern")
	}
	if got := a.Matcher(pat); got == nil || got.String() != pat {
		t.Fatalf("the analyzer must compile %q itself; holds %v", pat, got)
	}
	// Control: with the wrong matcher in place this would be false, the rule
	// switched off silently.
	if wrong.MatchString("echo hello") {
		t.Fatal("setup: the wrong matcher must not match the probe, or this test cannot tell the two apart")
	}
	if !a.matchRegexRule("echo hello", rule) {
		t.Error("the rule must still match: a wrong matcher in the map may not switch it off")
	}
}

func TestNewRegexAnalyzer_CompilesEveryPatternWithoutAMap(t *testing.T) {
	rules := []RegexRule{
		{ID: "a", Regex: `^echo\s+hello`, RegexExclude: `--dry-run`, Decision: "BLOCK"},
		{ID: "b", Regex: `^echo\s+hello`, Decision: "AUDIT"}, // the same pattern twice: one matcher
		{ID: "c", Prefixes: []string{"ls"}, Decision: "ALLOW"},
	}
	for name, a := range map[string]*RegexAnalyzer{
		"NewRegexAnalyzer":          NewRegexAnalyzer(rules),
		"WithMatchers, nil map":     NewRegexAnalyzerWithMatchers(rules, nil),
		"WithMatchers, a nil entry": NewRegexAnalyzerWithMatchers(rules, map[string]*regexlit.Matcher{`^echo\s+hello`: nil}),
	} {
		if len(a.regexCache) != 2 {
			t.Errorf("%s: holds %d matchers, want 2 (the regex and its exclude)", name, len(a.regexCache))
		}
		for _, p := range []string{`^echo\s+hello`, `--dry-run`} {
			if m := a.Matcher(p); m == nil || m.String() != p {
				t.Errorf("%s: no matcher for %q", name, p)
			}
		}
	}
}
