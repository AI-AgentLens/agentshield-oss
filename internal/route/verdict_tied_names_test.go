package route

import (
	"reflect"
	"slices"
	"testing"
)

// On a tie below BLOCK the kept record also names what the other verdicts
// name (ADR-065, #5633). Evidence only: Combined.Also is the one thing it sets.

// named is a verdict whose record names rules, each with the reason "why
// <rule>" and the node "n/<rule>". added are the ones a tie inside the lane put
// there.
func named(l Lane, decision, original string, rules, added []string) Verdict {
	x := Verdict{Lane: l, Decision: decision, OriginalDecision: original, Rules: rules, Added: added}
	for _, r := range slices.Concat(rules, added) {
		x.Reasons = append(x.Reasons, "why "+r)
		x.TaxonomyRefs = append(x.TaxonomyRefs, "n/"+r)
	}
	return x
}

func TestCombine_TiedNames(t *testing.T) {
	unearned := func(x Verdict) Verdict { x.Unearned = true; return x }
	unsure := func(x Verdict) Verdict { x.Notes = []Note{{Kind: "fake_parse_error", Uncertain: true}}; return x }
	one := func(l Lane, decision, original string, rules ...string) Verdict {
		return named(l, decision, original, rules, nil)
	}
	for _, c := range []struct {
		name   string
		vs     []Verdict
		winner int
		also   []string
	}{
		{"both name a rule: the kept one's, then the other's",
			[]Verdict{one(Structured, "AUDIT", "", "a"), one(POSIX, "AUDIT", "", "b")}, 0, []string{"b"}},
		{"a rule both name is not repeated",
			[]Verdict{one(Structured, "AUDIT", "", "a", "b"), one(POSIX, "AUDIT", "", "b", "c")}, 0, []string{"c"}},
		{"nor one the kept record gained inside its lane",
			[]Verdict{named(Structured, "AUDIT", "", []string{"a"}, []string{"b"}), one(POSIX, "AUDIT", "", "b")}, 0, nil},
		{"a name added inside the other lane follows, and moves no record",
			[]Verdict{one(Structured, "AUDIT", ""), named(POSIX, "AUDIT", "", nil, []string{"b"})}, 0, []string{"b"}},
		{"the other lane's own rule moves the record, as before, and its added name is on it already",
			[]Verdict{one(Structured, "AUDIT", ""), named(POSIX, "AUDIT", "", []string{"b"}, []string{"c"})}, 1, nil},
		{"every nested reading of one lane, in order",
			[]Verdict{one(PowerShell, "AUDIT", "", "a"), one(PowerShell, "AUDIT", "", "b"), one(PowerShell, "AUDIT", "", "c", "b")}, 0, []string{"b", "c"}},
		{"approvals tie too",
			[]Verdict{one(Structured, "REQUIRE_APPROVAL", ""), one(POSIX, "REQUIRE_APPROVAL", "", "b")}, 0, []string{"b"}},
		{"and the approvals audit-only mode lowered",
			[]Verdict{one(Structured, "AUDIT", "REQUIRE_APPROVAL", "a"), one(POSIX, "AUDIT", "REQUIRE_APPROVAL", "b")}, 0, []string{"b"}},

		// One reading, or no tie.
		{"one verdict", []Verdict{one(POSIX, "AUDIT", "", "a")}, 0, nil},
		{"a weaker verdict gives no name",
			[]Verdict{one(Structured, "REQUIRE_APPROVAL", "", "a"), one(POSIX, "AUDIT", "", "b")}, 0, nil},
		{"an ALLOW rule is no name for an AUDIT",
			[]Verdict{one(Structured, "AUDIT", "", "a"), one(POSIX, "ALLOW", "", "allow-b")}, 0, nil},
		{"a lowered BLOCK gets no plain AUDIT's name",
			[]Verdict{one(Structured, "AUDIT", "BLOCK", "a"), one(POSIX, "AUDIT", "", "b")}, 0, nil},

		// Ties that stay as they were.
		{"ALLOW", []Verdict{one(Structured, "ALLOW", "", "a"), one(POSIX, "ALLOW", "", "b")}, 0, nil},
		{"ALLOW raised by the floor", []Verdict{one(Structured, "ALLOW", "", "a"), unsure(one(PowerShell, "ALLOW", "", "b"))}, 0, nil},
		{"BLOCK", []Verdict{one(Structured, "BLOCK", "", "a"), one(POSIX, "BLOCK", "", "b")}, 0, nil},
		{"two lowered BLOCKs", []Verdict{one(Structured, "AUDIT", "BLOCK", "a"), one(POSIX, "AUDIT", "BLOCK", "b")}, 0, nil},
		{"a kept BLOCK", []Verdict{one(Structured, "AUDIT", "BLOCK", "a"), one(POSIX, "BLOCK", "", "b")}, 1, nil},

		// Verdicts that give no name.
		{"an unearned one", []Verdict{one(Structured, "AUDIT", "", "a"), unearned(one(POSIX, "AUDIT", "", "b"))}, 0, nil},
		{"a lane failure's sentinel, but the rule beside it",
			[]Verdict{one(Structured, "AUDIT", "", "a"), one(POSIX, "AUDIT", "", LaneFailureRule, "", "b")}, 0, []string{"b"}},
		{"the other grammar's reading of the same text",
			[]Verdict{one(POSIX, "AUDIT", "", "a"), one(PowerShell, "AUDIT", "", "b")}, 0, nil},
		{"two grammars beside MCP policy: neither gives, MCP policy does",
			[]Verdict{one(POSIX, "AUDIT", "", "a"), one(Structured, "AUDIT", "", "m"), one(PowerShell, "AUDIT", "", "b")}, 0, []string{"m"}},
		{"two grammars when MCP policy's record is kept",
			[]Verdict{one(Structured, "AUDIT", "", "m"), one(POSIX, "AUDIT", "", "a"), one(PowerShell, "AUDIT", "", "b")}, 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Combine(c.vs)
			var want Names
			for _, r := range c.also {
				want.Rules, want.Reasons = append(want.Rules, r), append(want.Reasons, "why "+r)
			}
			if got.Winner != c.winner || !slices.Equal(got.Also.Rules, want.Rules) || !slices.Equal(got.Also.Reasons, want.Reasons) {
				t.Fatalf("winner %d, also %+v; want %d and %+v", got.Winner, got.Also, c.winner, want)
			}
			for _, r := range c.also {
				if !slices.Contains(got.Also.TaxonomyRefs, "n/"+r) {
					t.Errorf("nodes %v lack %s's", got.Also.TaxonomyRefs, r)
				}
			}
			if len(c.also) == 0 && !reflect.DeepEqual(got.Also, Names{}) {
				t.Errorf("also %+v, want nothing", got.Also)
			}
		})
	}
}

// A note about a rule the record gains comes with it; the lane's other notes
// stay behind.
func TestCarriedNotes_FollowTheirRule(t *testing.T) {
	a := named(Structured, "AUDIT", "", []string{"a"}, nil)
	b := named(POSIX, "AUDIT", "", []string{"b"}, []string{"c"})
	how := Note{Kind: "dry_run", Rule: "c", Detail: "a -c argument reached a shell"}
	b.Notes = []Note{{Kind: "excused", Rule: "x"}, how, {Kind: "parse_fallback"}}
	vs := []Verdict{a, b}
	if got := CarriedNotes(vs, Combine(vs)); !slices.Equal(got, []Note{how}) {
		t.Errorf("carried %+v, want only %+v", got, how)
	}
}
