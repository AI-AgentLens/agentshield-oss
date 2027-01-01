package mcp

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/unicode"
)

// alreadyNormalName only skips work. This compares normalizeSeparators with
// the steps it skips, over every one- and two-byte name and every tool name
// and pattern the shipped packs hold.
func TestAlreadyNormalName_ChangesNoResult(t *testing.T) {
	full := func(s string) string {
		if r, changed := unicode.RecoverRenderedText(s); changed {
			s = r
		}
		return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(s), "-", "_"), " ", "_")
	}
	var fast, slow int
	check := func(s string) {
		if alreadyNormalName(s) {
			fast++
		} else {
			slow++
		}
		if got, want := normalizeSeparators(s), full(s); got != want {
			t.Errorf("normalizeSeparators(%q) = %q, want %q", s, got, want)
		}
	}
	check("")
	for a := 0; a < 256; a++ {
		check(string([]byte{byte(a)}))
		for b := 0; b < 256; b++ {
			check(string([]byte{byte(a), byte(b)}))
		}
	}
	names := 0
	ev := mcpEvaluatorFromDirs(t, mcpPacksDir())
	for _, r := range ev.policy.Rules {
		for _, n := range append([]string{r.Match.ToolName}, r.Match.ToolNameAny...) {
			names++
			check(n)
		}
	}
	for _, r := range ev.policy.StructuralRules {
		for _, n := range r.Match.ToolNameAny {
			names++
			check(n)
		}
	}
	if names < 1000 || fast == 0 || slow == 0 {
		t.Fatalf("%d shipped names, %d skipped, %d not: the comparison proves nothing", names, fast, slow)
	}
	t.Logf("%d shipped names; %d skipped the work, %d did not", names, fast, slow)
}
