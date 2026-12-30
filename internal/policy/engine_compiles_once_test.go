package policy

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// An engine build used to compile every rule's command_regex and
// command_regex_exclude twice: NewEngine for the regex-only fallback path, and
// analyzer.NewRegexAnalyzer for the pipeline. The second compile was about a
// third of what a build allocates (#5389; a hook call builds one engine).
// NewEngineWithAnalyzers now hands the engine's matchers to the analyzer.
//
// This test holds that on the shipped community rules: for every pattern the
// engine compiled, the pipeline's regex analyzer holds the same matcher, not a
// second one. It decides nothing about matching; the corpus and parity tests
// do that, on the same matchers.
func TestNewEngineWithAnalyzers_CompilesEachPatternOnce(t *testing.T) {
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatalf("LoadEmbeddedShellPacks: %v", err)
	}
	eng, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	var regex *analyzer.RegexAnalyzer
	for _, a := range eng.registry.Analyzers() {
		if ra, ok := a.(*analyzer.RegexAnalyzer); ok {
			regex = ra
		}
	}
	if regex == nil {
		t.Fatal("the pipeline has no regex analyzer")
	}
	// Denominator guard: with nothing compiled the loop below holds trivially.
	if len(eng.regexCache) < 500 {
		t.Fatalf("vacuous: the engine compiled %d patterns from the shipped rules, expected several hundred", len(eng.regexCache))
	}
	second := 0
	for pat, m := range eng.regexCache {
		got := regex.Matcher(pat)
		if got == nil {
			t.Errorf("the regex analyzer holds no matcher for a pattern the engine compiled: %.60q", pat)
			continue
		}
		if got != m {
			second++
		}
	}
	if second != 0 {
		t.Errorf("%d of %d patterns were compiled a second time for the regex analyzer; want 0", second, len(eng.regexCache))
	}

	// Control: a pipeline built without the engine's matchers compiles its own,
	// so the comparison above can fail.
	alone, err := BuildAnalyzerPipeline(pol, 2)
	if err != nil {
		t.Fatalf("BuildAnalyzerPipeline: %v", err)
	}
	for _, a := range alone.Analyzers() {
		ra, ok := a.(*analyzer.RegexAnalyzer)
		if !ok {
			continue
		}
		shared := 0
		for pat, m := range eng.regexCache {
			if ra.Matcher(pat) == m {
				shared++
			}
		}
		if shared != 0 {
			t.Errorf("control: a pipeline built alone shares %d matchers with the engine; want 0", shared)
		}
	}
}
