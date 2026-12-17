package policy

import (
	"strings"
	"testing"
)

func TestBareCarriageReturn(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		want      int
	}{
		{"none", "echo a", -1},
		{"empty", "", -1},
		{"windows line endings", "echo a\r\necho b\r\n", -1},
		{"windows line endings, last line feed trimmed", "echo a\r\necho b\r", -1},
		{"only a line ending", "\r\n", -1},
		{"only a carriage return", "\r", -1},
		{"in front of a hash", "\r#; echo a", 0},
		{"mid-line in front of a hash", "echo a \r#; echo b", 7},
		{"inside a word", "ec\rho a", 2},
		{"two in a row before a line feed", "echo a\r\r\necho b", 6},
		{"old Mac line endings", "echo a\recho b", 6},
		{"bare, then a windows line ending", "a\rb\r\n", 1},
	} {
		if got := bareCarriageReturn(tc.cmd); got != tc.want {
			t.Errorf("%s: bareCarriageReturn(%q) = %d, want %d", tc.name, tc.cmd, got, tc.want)
		}
	}
}

// #5342: a carriage return, a hash and a semicolon in front of a command hid
// it from every layer. Each row is a command the engine blocks on its own;
// with the three bytes in front, or mid-line behind a harmless command, it
// must still block.
func TestCarriageReturnHashDoesNotHideACommand_5342(t *testing.T) {
	pol := DefaultPolicy()
	pol.Rules = append(pol.Rules,
		Rule{ID: "custom-block-zzread", Match: Match{CommandRegex: `zzread\s+/zz/secret`, CommandIntentExclude: []string{"is_bash_comment"}}, Decision: DecisionBlock, Reason: "zzread of the secret"},
		Rule{ID: "custom-block-zzstruct", Match: Match{Structural: &StructuralMatch{Executable: StringOrList{"zzwipe"}, ArgsAny: []string{"/zz/**"}}}, Decision: DecisionBlock, Reason: "zzwipe"},
	)
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	for _, cmd := range []string{"zzread /zz/secret", "zzwipe /zz/data"} {
		if r := engine.Evaluate(cmd, nil); r.Decision != DecisionBlock {
			t.Fatalf("control %q decided %v; want BLOCK", cmd, r.Decision)
		}
		for _, head := range []string{"\r#; ", "\r#;", "echo a \r#; ", "\r# note; ", "\t\r#; "} {
			r := engine.Evaluate(head+cmd, nil)
			if r.Decision != DecisionBlock || !has(r.TriggeredRules, "unicode-control-char") {
				t.Errorf("%q decided %v rules=%v; want BLOCK naming unicode-control-char", head+cmd, r.Decision, r.TriggeredRules)
				continue
			}
			found := false
			for _, why := range r.Reasons {
				if strings.Contains(why, "Carriage return U+000D") {
					found = true
				}
			}
			if !found {
				t.Errorf("%q: no reason names the carriage return: %v", head+cmd, r.Reasons)
			}
		}
	}
}

// Line endings are not reported, and a real comment stays a comment.
func TestCarriageReturnLineEndingsAreLeftAlone_5342(t *testing.T) {
	pol := DefaultPolicy()
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	for _, cmd := range []string{
		"echo a\r\necho b\r\n",
		"echo a\r\necho b\r",
		"echo a\r",
		"# a note\r\necho a\r\n",
		" #; echo a",
		"\t#; echo a",
	} {
		r := engine.Evaluate(cmd, nil)
		if has(r.TriggeredRules, "unicode-control-char") {
			t.Errorf("%q names unicode-control-char (%v); a line ending or a real comment must not", cmd, r.Reasons)
		}
	}
}

// Audit-only mode records the would-be block, as for any other control
// character.
func TestCarriageReturnHash_AuditOnly_5342(t *testing.T) {
	pol := DefaultPolicy()
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	engine.SetMode("audit-only")
	r := engine.Evaluate("\r#; echo a", nil)
	if r.Decision != DecisionAudit || r.OriginalDecision != DecisionBlock || !has(r.TriggeredRules, "unicode-control-char") {
		t.Errorf("audit-only: decided %v, would have decided %q, rules=%v; want AUDIT, BLOCK, unicode-control-char", r.Decision, r.OriginalDecision, r.TriggeredRules)
	}
}
