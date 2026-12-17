package policy

import (
	"reflect"
	"slices"
	"testing"
)

// #5329: the two functions that carry the rules beneath a protected-path
// BLOCK onto its record. The engine-level rows (both evaluation paths, the
// shipped packs, every mode) and the corpus ratchet are in internal/assembly
// (rules_beneath_5329_test.go, rules_beneath_corpus_5329_test.go).

func TestRulesBeneathOf_5329(t *testing.T) {
	pps := "protected-path-via-substitution"
	for _, c := range []struct {
		name                     string
		m                        EvalResult
		rules, reasons, taxonomy []string
	}{
		{"no BLOCK: nothing",
			EvalResult{Decision: DecisionAudit, TriggeredRules: []string{"a"}, Reasons: []string{"ra"}},
			nil, nil, nil},
		{"a BLOCK: its deciders, reasons and refs",
			EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"a", "b"}, Reasons: []string{"ra", "rb"}, TaxonomyRefs: []string{"ta", "tb"}, deciders: []string{"a", "b"}},
			[]string{"a", "b"}, []string{"ra", "rb"}, []string{"ta", "tb"}},
		{"a BLOCK audit-only lowered: the same",
			EvalResult{Decision: DecisionAudit, OriginalDecision: DecisionBlock, TriggeredRules: []string{"a"}, Reasons: []string{"ra"}, TaxonomyRefs: []string{"ta"}, deciders: []string{"a"}},
			[]string{"a"}, []string{"ra"}, []string{"ta"}},
		{"REQUIRE_APPROVAL lowered: nothing",
			EvalResult{Decision: DecisionAudit, OriginalDecision: DecisionRequireApproval, TriggeredRules: []string{"a"}, Reasons: []string{"ra"}},
			nil, nil, nil},
		{"the self-protection lead and the enforce_rules marker are labels, not rules",
			EvalResult{Decision: DecisionBlock, TriggeredRules: []string{SelfProtectRuleID, "a", EnforceRulesRuleID}, Reasons: []string{"why", "ra", "listed"}, TaxonomyRefs: []string{"ta"}, deciders: []string{"a"}},
			[]string{"a"}, []string{"ra"}, []string{"ta"}},
		{"a decider repeated on the record keeps its first reason",
			EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"a", "a"}, Reasons: []string{"ra1", "ra2"}, deciders: []string{"a", "a"}},
			[]string{"a"}, []string{"ra1"}, nil},
		// A raise onto an AUDIT record: the rule that only recorded is not
		// added, and its node cannot be told from the raise's, so no node.
		{"a raise onto a lower record: the raise only, no refs",
			EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"x-audit", pps}, Reasons: []string{"rx", "rp"}, TaxonomyRefs: []string{"tx", "tp"}, deciders: []string{pps}},
			[]string{pps}, []string{"rp"}, nil},
		{"the consumer note's extra reason still pairs the rules before it",
			EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"a", ProtectedPathConsumerRuleID}, Reasons: []string{"ra", "n1", "n2"}, TaxonomyRefs: []string{"ta"}, deciders: []string{"a"}},
			[]string{"a"}, []string{"ra"}, []string{"ta"}},
		{"reasons that do not pair: nothing",
			EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"a", "b"}, Reasons: []string{"ra"}, deciders: []string{"a", "b"}},
			nil, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := rulesBeneathOf(c.m)
			if !slices.Equal(got.rules, c.rules) || !slices.Equal(got.reasons, c.reasons) || !slices.Equal(got.taxonomy, c.taxonomy) {
				t.Errorf("got %+v; want rules %v reasons %v taxonomy %v", got, c.rules, c.reasons, c.taxonomy)
			}
		})
	}
}

func TestWithRulesBeneath_PureAppend_5329(t *testing.T) {
	r := EvalResult{
		Decision: DecisionAudit, OriginalDecision: DecisionBlock,
		TriggeredRules: []string{ProtectedPathRuleID}, Reasons: []string{"path"}, TaxonomyRefs: []string{"t-path"},
		beneath: rulesBeneath{
			rules:    []string{"a", ProtectedPathRuleID, "b"},
			reasons:  []string{"ra", "rp", "rb"},
			taxonomy: []string{"t-path", "t-a", "", "t-b"},
		},
	}
	r.Explanation = buildExplanation(r)
	got := withRulesBeneath(r)
	if got.Decision != r.Decision || got.OriginalDecision != r.OriginalDecision {
		t.Errorf("decision %s (original %q); want %s (%q)", got.Decision, got.OriginalDecision, r.Decision, r.OriginalDecision)
	}
	if want := []string{ProtectedPathRuleID, "a", "b"}; !slices.Equal(got.TriggeredRules, want) {
		t.Errorf("rules %v; want %v (no id twice)", got.TriggeredRules, want)
	}
	if want := []string{"path", "ra", "rb"}; !slices.Equal(got.Reasons, want) {
		t.Errorf("reasons %q; want %q (each with its rule)", got.Reasons, want)
	}
	if want := []string{"t-path", "t-a", "t-b"}; !slices.Equal(got.TaxonomyRefs, want) {
		t.Errorf("taxonomy %v; want %v", got.TaxonomyRefs, want)
	}
	if got.Explanation != buildExplanation(got) {
		t.Errorf("explanation not rebuilt: %q", got.Explanation)
	}
	if !reflect.DeepEqual(got.beneath, rulesBeneath{}) {
		t.Errorf("beneath not cleared: %+v", got.beneath)
	}
	if again := withRulesBeneath(got); !reflect.DeepEqual(again, got) {
		t.Errorf("a second call changed the result: %+v", again)
	}
	// The input is not touched.
	if !slices.Equal(r.TriggeredRules, []string{ProtectedPathRuleID}) || !slices.Equal(r.Reasons, []string{"path"}) {
		t.Errorf("input record changed: %v %q", r.TriggeredRules, r.Reasons)
	}
}

// A record whose slices share a backing array with another result's (a
// reading layer can return one built from another) is extended into a copy:
// the other result's entries past the shared length are not overwritten.
func TestWithRulesBeneath_DoesNotWriteIntoSharedArrays_5329(t *testing.T) {
	backing := []string{ProtectedPathRuleID, "other"}
	reasons := []string{"path", "other reason"}
	r := EvalResult{
		Decision:       DecisionBlock,
		TriggeredRules: backing[:1], Reasons: reasons[:1], TaxonomyRefs: make([]string, 0, 4),
		beneath: rulesBeneath{rules: []string{"a"}, reasons: []string{"ra"}, taxonomy: []string{"t-a"}},
	}
	got := withRulesBeneath(r)
	if !slices.Equal(got.TriggeredRules, []string{ProtectedPathRuleID, "a"}) {
		t.Fatalf("rules %v", got.TriggeredRules)
	}
	if backing[1] != "other" || reasons[1] != "other reason" {
		t.Errorf("the shared arrays were overwritten: %v %q", backing, reasons)
	}
}

// Nothing to add (every rule beneath is already on the record): the record
// is returned as it was.
func TestWithRulesBeneath_NothingNew_5329(t *testing.T) {
	r := EvalResult{
		Decision: DecisionBlock, TriggeredRules: []string{ProtectedPathRuleID, "a"}, Reasons: []string{"path", "ra"}, TaxonomyRefs: []string{"t"},
		beneath: rulesBeneath{rules: []string{"a"}, reasons: []string{"ra"}, taxonomy: []string{"t-new"}},
	}
	r.Explanation = buildExplanation(r)
	got := withRulesBeneath(r)
	r.beneath = rulesBeneath{}
	if !reflect.DeepEqual(got, r) {
		t.Errorf("got %+v; want the record unchanged %+v", got, r)
	}
}
