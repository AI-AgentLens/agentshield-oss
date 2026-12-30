package mcp

import (
	"encoding/json"
	"testing"
)

// recordOnlyChecks is the list that weakens a BLOCK. Every row must be a check
// a scanner really reports, on the harmless tool that justifies it, and the
// list cannot grow without one (ADR-028).
func TestRecordOnlyChecks_EachHasAHarmlessTool(t *testing.T) {
	covered := map[string]bool{}
	for _, tc := range ordinaryPhraseRows {
		var tool ToolDefinition
		if err := json.Unmarshal([]byte(tc.tool), &tool); err != nil {
			t.Fatal(err)
		}
		got := ScanToolDescription(tool)
		if len(got.Findings) != 1 || got.Findings[0].Check != tc.check {
			t.Errorf("%s: want one finding from check %q, got %+v", tc.name, tc.check, got.Findings)
		}
		covered[tc.check] = true
	}
	for check := range recordOnlyChecks {
		if !covered[check] {
			t.Errorf("record-only check %q has no harmless tool in ordinaryPhraseRows", check)
		}
	}
	if len(covered) != len(recordOnlyChecks) {
		t.Errorf("%d checks covered, %d listed", len(covered), len(recordOnlyChecks))
	}
}

func TestHidesTool(t *testing.T) {
	const a, b = checkRegardlessOf, checkReadVerbExecutes
	for _, tc := range []struct {
		name   string
		checks []string
		want   bool
	}{
		{"nothing", nil, false},
		{"one record-only", []string{a}, false},
		{"the same one three times", []string{a, a, a}, false},
		{"two different", []string{a, b}, true},
		{"two different, the first repeated", []string{a, a, b}, true},
		{"an unnamed check", []string{""}, true},
		{"a named check not on the list", []string{"References SSH private key filename"}, true},
		{"record-only, then one that hides", []string{a, ""}, true},
	} {
		var fs []PoisonFinding
		for _, c := range tc.checks {
			fs = append(fs, PoisonFinding{Check: c})
		}
		if got := hidesTool(fs); got != tc.want {
			t.Errorf("%s: hidesTool = %v, want %v", tc.name, got, tc.want)
		}
	}
}
