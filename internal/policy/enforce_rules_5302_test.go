package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// #5302: the policy's enforce_rules. The engine-level behaviour on every
// surface is in internal/assembly (enforce_rules_5302_test.go) and
// internal/cli; these pin the policy layer.

// A Policy field that clonePolicy or mergeUserOverDefaults does not carry
// silently disappears on every install with packs: disable_rules did, and
// `agentshield rule disable` stopped working (2026-04-27). This walks every
// exported field, so a field added later is checked too.
func TestPolicyFields_SurviveCloneAndMerge_5302(t *testing.T) {
	// Fields that do not reach the engine through the merged policy, each
	// with the reason. Anything else must survive both.
	notCarried := map[string]string{
		// config.Load reads enforcement_mode from the policy file itself
		// (loadPolicyEnforcementMode); the merged policy never needs it.
		"EnforcementMode": "read from the file by config.Load",
	}
	user := &Policy{}
	v := reflect.ValueOf(user).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if !f.IsExported() {
			continue
		}
		fillNonZero(t, f.Name, v.Field(i))
	}

	merged := mergeUserOverDefaults(&Policy{}, user)
	cloned := clonePolicy(merged)
	for _, c := range []struct {
		name string
		got  *Policy
	}{{"merge", merged}, {"clone of the merge", cloned}} {
		gv := reflect.ValueOf(c.got).Elem()
		for i := 0; i < gv.NumField(); i++ {
			f := gv.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			if why, ok := notCarried[f.Name]; ok && c.name != "merge" {
				t.Logf("%s: %s not carried (%s)", c.name, f.Name, why)
				continue
			}
			if gv.Field(i).IsZero() {
				t.Errorf("%s drops Policy.%s", c.name, f.Name)
			}
		}
	}
	if !slices.Equal(cloned.EnforceRules, []string{"x"}) {
		t.Fatalf("clone of the merge: EnforceRules %v; want [x]", cloned.EnforceRules)
	}
	// The clone is a copy, not an alias.
	cloned.EnforceRules[0] = "y"
	if merged.EnforceRules[0] != "x" {
		t.Error("clonePolicy shares EnforceRules' backing array with its input")
	}
}

// fillNonZero sets v to a non-zero value of its kind; a nested struct gets
// one non-zero field, which is enough for IsZero to see it.
func fillNonZero(t *testing.T, name string, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fillNonZero(t, name+"[0]", s.Index(0))
		v.Set(s)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() && v.Field(i).CanSet() {
				fillNonZero(t, name+"."+v.Type().Field(i).Name, v.Field(i))
				return
			}
		}
		t.Fatalf("%s: a struct with no settable field", name)
	case reflect.Float64:
		v.SetFloat(1)
	case reflect.Ptr:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Int, reflect.Int64:
		v.SetInt(1)
	default:
		t.Fatalf("%s: kind %s not handled; extend fillNonZero", name, v.Kind())
	}
}

// From the policy file to the engine's policy: Load, then the embedded and
// disk pack layers the hook and every other surface run (both clone).
func TestEnforceRules_LoadThroughPackLayers_5302(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(file, []byte("version: \"0.1\"\nenforce_rules:\n  - zz5302-a\n  - guardian-secrets_in_command\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	pol, _, err = LoadEmbeddedShellPacks(pol)
	if err != nil {
		t.Fatal(err)
	}
	pol, _, err = LoadPacks(filepath.Join(dir, "no-packs-here"), pol)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"zz5302-a", "guardian-secrets_in_command"}
	if !slices.Equal(pol.EnforceRules, want) {
		t.Errorf("EnforceRules after the pack layers: %v; want %v", pol.EnforceRules, want)
	}
	if in := pol.ForToolCalls(); !slices.Equal(in.EnforceRules, want) {
		t.Errorf("ForToolCalls: %v; want %v", in.EnforceRules, want)
	}
	in, _, err := LoadDeclaredToolCallInputs(file, filepath.Join(dir, "no-packs-here"))
	if err != nil || !slices.Equal(in.EnforceRules, want) {
		t.Errorf("LoadDeclaredToolCallInputs: %v (err %v); want %v", in.EnforceRules, err, want)
	}
}

// Contract item 9: an id that keeps nothing is a config warning, for the
// families the shell policy can check; ids it cannot check are not.
func TestEnforceRules_ConfigWarnings_5302(t *testing.T) {
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var shipped, recordOnly string
	for _, r := range pol.Rules {
		switch {
		case strings.HasPrefix(r.ID, "ts-") && r.Decision == DecisionBlock:
			shipped = r.ID
		case strings.HasPrefix(r.ID, "ts-") && r.Decision == DecisionAudit:
			recordOnly = r.ID
		}
	}
	if shipped == "" || recordOnly == "" {
		t.Fatal("setup: no BLOCK or no AUDIT ts- rule in the embedded packs")
	}
	pol.DisableRules = []string{"ts-zz5302-disabled"}
	pol.EnforceRules = []string{
		shipped,                         // a loaded BLOCK rule: fine
		recordOnly,                      // a loaded rule that never blocks: warn
		"ts-zz5302-no-such-rule",        // a pack namespace, no such rule: warn
		"ts-zz5302-disabled",            // disabled: warn
		"",                              // empty: warn
		"guardian-secrets_in_command",   // Go-built: not checked
		ProtectedPathRuleID,             // Go-built: not checked
		"mcp-zz5302-some-tool-rule",     // tool-call rule: not checked here
		"ne-block-unlisted-destination", // Go-built inside a pack namespace
		"zz5302custom",                  // no family to check it against
	}
	got := pol.ConfigWarnings()
	want := map[string]bool{"ts-zz5302-no-such-rule": true, "ts-zz5302-disabled": true, "empty": true, recordOnly: true}
	if len(got) != len(want) {
		t.Fatalf("warnings %q; want one each for %v", got, want)
	}
	for _, w := range got {
		switch {
		case strings.Contains(w, `"ts-zz5302-no-such-rule"`) && strings.Contains(w, "no loaded shell rule"):
		case strings.Contains(w, `"ts-zz5302-disabled"`) && strings.Contains(w, "disable_rules"):
		case strings.Contains(w, "empty entry"):
		case strings.Contains(w, `"`+recordOnly+`"`) && strings.Contains(w, "never blocks"):
		default:
			t.Errorf("unexpected warning %q", w)
		}
	}
	// No list, no warning: the allowlist's lines are unchanged.
	pol.EnforceRules = nil
	if w := pol.ConfigWarnings(); len(w) != 0 {
		t.Errorf("no list: warnings %q", w)
	}
}

// keptOnTie raises the reading a layer picked for a BLOCK the other reading
// kept, under that BLOCK's provenance: a BLOCK the list kept leads with the
// listed rule that kept it in the other reading, with its reason (#5374),
// then picked's rules, and ends with the enforce_rules marker, not the
// self-protection lead.
func TestKeptOnTie_EnforceRulesProvenance_5302(t *testing.T) {
	picked := EvalResult{Decision: DecisionAudit, OriginalDecision: DecisionBlock, TriggeredRules: []string{"unlisted"}, Reasons: []string{"u"}}
	other := keptByEnforceRules(EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"listed"}, Reasons: []string{"l"}}, []string{"listed"})
	if !slices.Equal(other.TriggeredRules, []string{"listed", EnforceRulesRuleID}) || !slices.Equal(other.Reasons, []string{"l", EnforceRulesKeptReason([]string{"listed"})}) {
		t.Fatalf("keptByEnforceRules: %v %q; want the decided rule first, the marker after it", other.TriggeredRules, other.Reasons)
	}
	got := keptOnTie(picked, other)
	if got.Decision != DecisionBlock || got.OriginalDecision != "" ||
		!slices.Equal(got.TriggeredRules, []string{"listed", "unlisted", EnforceRulesRuleID}) ||
		!slices.Equal(got.Reasons, []string{"l", "u", EnforceRulesKeptReason([]string{"listed"})}) {
		t.Errorf("keptOnTie: %+v; want BLOCK, the listed rule first, then the picked record, then the marker naming the listed rule", got)
	}
	if got.kept.by != EnforceRulesRuleID || !got.kept.trailed || got.kept.led || !slices.Equal(got.kept.listed(), []string{"listed"}) {
		t.Errorf("provenance %+v; want by %s, trailed, listing the rule that kept it", got.kept, EnforceRulesRuleID)
	}
	if w := withoutKeptLead(got); !slices.Equal(w, []string{"listed", "unlisted"}) {
		t.Errorf("withoutKeptLead: %v; want the marker set aside", w)
	}
	// The self-protection lead is unchanged.
	sp := keptOnTie(picked, keptForSelfProtection(EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"x"}, Reasons: []string{"x"}}, SelfProtectKeptReasonPrefix+"why"))
	if sp.TriggeredRules[0] != SelfProtectRuleID {
		t.Errorf("self-protection tie: %v; want the %s lead", sp.TriggeredRules, SelfProtectRuleID)
	}
}

// EnforcedDeciders matches ids exactly, never the lead itself.
func TestEnforcedDeciders_Exact_5302(t *testing.T) {
	list := []string{"a-rule", "B-RULE", " c-rule", EnforceRulesRuleID}
	got := EnforcedDeciders(list, []string{EnforceRulesRuleID, "a-rule", "b-rule", "c-rule", "a-rule", "a-rule-x"})
	if !slices.Equal(got, []string{"a-rule"}) {
		t.Errorf("EnforcedDeciders: %v; want [a-rule]", got)
	}
	if got := EnforcedDeciders(nil, []string{"a-rule"}); got != nil {
		t.Errorf("no list: %v", got)
	}
}
