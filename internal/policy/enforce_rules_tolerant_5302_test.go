package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Codex finding 1 on 022cd7a4: a mistake in enforce_rules must never fail
// the policy load. A file that fails to load sends every surface to its
// fail-safe path, enforce mode included, so a typo in the new setting would
// suspend unrelated enforcement (main loads the same file: the key is
// unknown there). A bare string is a one-element list; any other shape
// leaves the list empty with a config warning naming the field; the rest of
// the policy loads either way.
func TestEnforceRules_MalformedNeverFailsTheLoad_5302(t *testing.T) {
	rule := "rules:\n  - id: zz5302-tolerant\n    match:\n      command_regex: '^zz5302-tolerant'\n    decision: BLOCK\n    reason: zz5302\n"
	for _, c := range []struct {
		name, yaml string
		want       []string
		warns      bool
	}{
		{"a bare string", "enforce_rules: zz5302-one\n", []string{"zz5302-one"}, false},
		{"a list", "enforce_rules:\n  - zz5302-one\n  - zz5302-two\n", []string{"zz5302-one", "zz5302-two"}, false},
		{"an empty list", "enforce_rules: []\n", nil, false},
		{"a mapping", "enforce_rules:\n  zz5302-one: true\n", nil, true},
		{"a number", "enforce_rules: 5302\n", nil, true},
		{"a boolean", "enforce_rules: true\n", nil, true},
		{"a nested list", "enforce_rules:\n  - [zz5302-one]\n", nil, true},
		{"a list with a non-string item", "enforce_rules:\n  - zz5302-one\n  - 7\n", nil, true},
		{"a list with a mapping item", "enforce_rules:\n  - zz5302-one\n  - {id: x}\n", nil, true},
		// Explicit tags (Codex pass 2): yaml.v3 skips a field's own decoder
		// for a !!null-tagged node and then decodes by kind, so a !!null
		// mapping was a type error before the load could warn.
		{"a mapping tagged !!null", "enforce_rules: !!null {typo: true}\n", nil, true},
		{"a mapping tagged !!str", "enforce_rules: !!str {typo: true}\n", nil, true},
		{"a list tagged !!null", "enforce_rules: !!null [zz5302-one]\n", nil, true},
		{"a word tagged !!seq", "enforce_rules: !!seq zz5302-one\n", nil, true},
		{"a word tagged !!map", "enforce_rules: !!map zz5302-one\n", nil, true},
		{"a null", "enforce_rules: ~\n", nil, false},
		{"an alias to a list", "zz5302_ids: &ids [zz5302-one, zz5302-two]\nenforce_rules: *ids\n", []string{"zz5302-one", "zz5302-two"}, false},
		{"an alias to a mapping", "zz5302_bad: &bad {typo: true}\nenforce_rules: *bad\n", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "policy.yaml")
			if err := os.WriteFile(file, []byte("version: \"0.1\"\n"+c.yaml+rule), 0o600); err != nil {
				t.Fatal(err)
			}
			pol, err := Load(file)
			if err != nil {
				t.Fatalf("Load: %v; a malformed enforce_rules must not fail the load", err)
			}
			if !slices.ContainsFunc(pol.Rules, func(r Rule) bool { return r.ID == "zz5302-tolerant" }) {
				t.Errorf("the rest of the policy did not load: rules %d", len(pol.Rules))
			}
			got := []string(pol.EnforceRules)
			if len(got) != len(c.want) || !slices.Equal(got, c.want) && len(c.want) > 0 {
				t.Errorf("EnforceRules %q; want %q", got, c.want)
			}
			// The warning survives the pack layers every surface runs.
			layered, _, err := LoadEmbeddedShellPacks(pol)
			if err != nil {
				t.Fatal(err)
			}
			warned := slices.ContainsFunc(layered.ConfigWarnings(), func(w string) bool { return strings.Contains(w, "enforce_rules") && strings.Contains(w, "not a list") })
			if warned != c.warns {
				t.Errorf("warnings %q; want an enforce_rules shape warning: %v", layered.ConfigWarnings(), c.warns)
			}
		})
	}
}

// A policy file whose only key is a malformed enforce_rules still loads the
// baseline: DefaultPolicy's rules and protected paths.
func TestEnforceRules_MalformedOnlyKeyLoadsTheBaseline_5302(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, []byte("enforce_rules: !!null {typo: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := Load(file)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	base := DefaultPolicy()
	if len(pol.Rules) != len(base.Rules) || len(pol.Defaults.ProtectedPaths) != len(base.Defaults.ProtectedPaths) || len(pol.EnforceRules) != 0 {
		t.Errorf("rules %d, protected paths %d, enforce_rules %v; want the baseline's %d and %d, and no list", len(pol.Rules), len(pol.Defaults.ProtectedPaths), pol.EnforceRules, len(base.Rules), len(base.Defaults.ProtectedPaths))
	}
	if !slices.ContainsFunc(pol.ConfigWarnings(), func(w string) bool { return strings.Contains(w, "enforce_rules") }) {
		t.Errorf("warnings %q; want one naming enforce_rules", pol.ConfigWarnings())
	}
}

// The engine built from such a file still blocks in enforce mode.
func TestEnforceRules_MalformedKeepsEnforceModeBlocking_5302(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.yaml")
	body := "version: \"0.1\"\nenforce_rules:\n  zz5302: [1, 2]\nrules:\n  - id: zz5302-tolerant\n    match:\n      command_regex: '^zz5302-tolerant'\n    decision: BLOCK\n    reason: zz5302\n"
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := Load(file)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	if r := e.Evaluate("zz5302-tolerant now", nil); r.Decision != DecisionBlock {
		t.Errorf("enforce mode with a malformed enforce_rules: %s %v; want BLOCK", r.Decision, r.TriggeredRules)
	}
}
