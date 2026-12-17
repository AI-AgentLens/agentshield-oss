package policy

import (
	"slices"
	"testing"
)

// leadWithDeciders on its own: rules, reasons and nodes move together; the
// reasons past the last rule stay last; an unpaired or decider-less record is
// left as it is; a node the record does not carry is not added.
func TestLeadWithDeciders_5304(t *testing.T) {
	r := EvalResult{
		Decision:       DecisionBlock,
		TriggeredRules: []string{"rec", "dec", ProtectedPathConsumerRuleID},
		Reasons:        []string{"rec r", "dec r", "consumer note 1", "consumer note 2"},
		TaxonomyRefs:   []string{"rec/node", "dec/node"},
		deciders:       []string{"dec"},
	}
	noteNode(&r, "dec", "dec/node")
	got := leadWithDeciders(r)
	if !slices.Equal(got.TriggeredRules, []string{"dec", "rec", ProtectedPathConsumerRuleID}) ||
		!slices.Equal(got.Reasons, []string{"dec r", "rec r", "consumer note 1", "consumer note 2"}) ||
		!slices.Equal(got.TaxonomyRefs, []string{"dec/node", "rec/node"}) {
		t.Errorf("got %v %q %v", got.TriggeredRules, got.Reasons, got.TaxonomyRefs)
	}
	if !slices.Equal(r.TriggeredRules, []string{"rec", "dec", ProtectedPathConsumerRuleID}) || !slices.Equal(r.TaxonomyRefs, []string{"rec/node", "dec/node"}) {
		t.Errorf("the input was changed in place: %v %v", r.TriggeredRules, r.TaxonomyRefs)
	}

	short := r
	short.Reasons = []string{"rec r"}
	if got := leadWithDeciders(short); !slices.Equal(got.TriggeredRules, short.TriggeredRules) {
		t.Errorf("unpaired record reordered: %v", got.TriggeredRules)
	}
	none := r
	none.deciders = []string{"elsewhere"}
	if got := leadWithDeciders(none); !slices.Equal(got.TriggeredRules, none.TriggeredRules) || !slices.Equal(got.TaxonomyRefs, none.TaxonomyRefs) {
		t.Errorf("a record naming no decider was reordered: %v %v", got.TriggeredRules, got.TaxonomyRefs)
	}
	absent := r
	absent.nodes = nil
	noteNode(&absent, "dec", "not/on/the/record")
	if got := leadWithDeciders(absent); !slices.Equal(got.TaxonomyRefs, []string{"rec/node", "dec/node"}) {
		t.Errorf("taxonomy %v; a node the record does not carry must not be added or moved", got.TaxonomyRefs)
	}
}
