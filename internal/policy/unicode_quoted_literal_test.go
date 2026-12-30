package policy

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// TestInvisibleCharInsideQuotedStringRecords pins a policy decision: a literal
// invisible character in a shell command is recorded, quoted or not, and does
// not stop it (ADR-025). It BLOCKed on purpose from 2026-10-23 (Gary, on #4492:
// what a reviewer sees on screen differs from what runs) until ADR-025, which
// measured those stops on the golden dataset: none of them was right. The
// record keeps the evidence for the reviewer. The language's ASCII escape
// (backslash, u, 200b) still names nothing.
//
// The characters are built with rune() so this file stays plain ASCII: a raw
// invisible character in source is the same review hazard the rule exists for.
func TestInvisibleCharInsideQuotedStringRecords(t *testing.T) {
	base := DefaultPolicy()
	merged, _, err := LoadEmbeddedShellPacks(base)
	if err != nil {
		t.Fatalf("LoadEmbeddedShellPacks failed: %v", err)
	}
	engine, err := NewEngineWithAnalyzers(merged, 0)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers failed: %v", err)
	}
	eval := func(command string) EvalResult {
		normalized := normalize.NormalizeCommand(command, "")
		return engine.EvaluateWithParsed(command, normalized.Paths, normalized.Parsed)
	}
	zwsp, rlo := string(rune(0x200B)), string(rune(0x202E))

	recorded := []struct {
		name, command, wantRule string
	}{
		{"zero-width space in a quoted Python string", "python3 -c \"print(s.replace('" + zwsp + "', ''))\"", "unicode-zero-width"},
		{"bidi override in a quoted fixture write", "printf '%s\\n' 'abc" + rlo + "def' > fixture.txt", "unicode-bidi-override"},
	}
	for _, tt := range recorded {
		t.Run(tt.name, func(t *testing.T) {
			r := eval(tt.command)
			if r.Decision != DecisionAudit || !containsRule(r.TriggeredRules, tt.wantRule) {
				t.Errorf("%q: decision %s rules %v, want AUDIT with %s", tt.command, r.Decision, r.TriggeredRules, tt.wantRule)
			}
		})
	}

	// The escaped spelling writes no invisible character, so it names none.
	escaped := "python3 -c \"print(s.replace('" + `\` + "u200b', ''))\""
	if r := eval(escaped); r.Decision == DecisionBlock || hasUnicodeRule(r.TriggeredRules) {
		t.Errorf("%q: decision %s rules %v; the ASCII escape spelling must not BLOCK", escaped, r.Decision, r.TriggeredRules)
	}
}

func hasUnicodeRule(rules []string) bool {
	for _, r := range rules {
		if strings.HasPrefix(r, "unicode-") {
			return true
		}
	}
	return false
}
