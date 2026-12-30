package policy

import (
	"reflect"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/dryrun"
)

// ADR-034 (#5544): on a plain AUDIT tie the dry run's layer adds the recovered
// text's rules to the as-written record. These rows use a small policy of
// made-up commands, so each side of the tie is known.

// tieEngine is an engine whose rules read one made-up program each. The commands
// below splice the inner program's name (`zz\inner`) inside the text a shell
// gets: the pipeline reads a plain `bash -c` body as written, so only a spliced
// name is seen by the recovered text's evaluation alone. Each row checks that.
func tieEngine(t *testing.T, mode string, def Decision, enforce ...string) *Engine {
	t.Helper()
	rule := func(id string, d Decision, regex string) Rule {
		return Rule{ID: id, Taxonomy: "zz/" + id, Decision: d, Reason: "reason of " + id, Match: Match{CommandRegex: regex}}
	}
	pol := DefaultPolicy()
	pol.Defaults.Decision = def
	pol.EnforceRules = enforce
	pol.Rules = []Rule{
		rule("zz-inner", DecisionAudit, `^zzinner\b`),
		rule("zz-second", DecisionAudit, `^zzinner\b.* --second\b`),
		rule("zz-other", DecisionAudit, `^zzother\b`),
		rule("zz-inner-stop", DecisionBlock, `^zzinnerstop\b`),
		rule("zz-inner-ask", DecisionRequireApproval, `^zzinnerask\b`),
		rule("zz-inner-allow", DecisionAllow, `^zzallow\b`),
		rule("zz-outer", DecisionAudit, `^bash -c\b`),
		rule("zz-outer-stop", DecisionBlock, `^sh -c\b`),
		rule("zz-outer-ask", DecisionRequireApproval, `^dash -c\b`),
		rule("zz-outer-allow", DecisionAllow, `^zsh -c\b`),
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	e.SetMode(mode)
	return e
}

func dryRunNotes(r EvalResult) []analyzer.Note {
	var out []analyzer.Note
	for _, n := range r.Notes {
		if n.Kind == analyzer.NoteDryRun {
			out = append(out, n)
		}
	}
	return out
}

// TestDryRunAuditTie_NamesFollowTheRecord is the rule: the as-written names
// first, the payload's after them, each with its reason and its node, and a
// note naming the first rule added. The decision is the as-written one.
func TestDryRunAuditTie_NamesFollowTheRecord(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	for _, c := range []struct {
		name, cmd    string
		off, on      []string
		noted, reach string
	}{
		{"nothing as written", "ksh -c 'zz\\inner --go'", nil, []string{"zz-inner"}, "zz-inner", "a -c argument reached a shell"},
		{"a rule as written", "bash -c 'zz\\inner --go'", []string{"zz-outer"}, []string{"zz-outer", "zz-inner"}, "zz-inner", "a -c argument reached a shell"},
		{"two payload rules", "bash -c 'zz\\inner --second'", []string{"zz-outer"}, []string{"zz-outer", "zz-inner", "zz-second"}, "zz-inner", "a -c argument reached a shell"},
		{"no payload rule", "bash -c 'zz\\nothing --go'", []string{"zz-outer"}, []string{"zz-outer"}, "", ""},
	} {
		for _, mode := range []string{"enforce", "audit-only"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				e := tieEngine(t, mode, DecisionAudit)
				off, on := dryRunEval(e, c.cmd, DryRunOff), dryRunEval(e, c.cmd, DryRunStricter)
				if !slices.Equal(off.TriggeredRules, c.off) && len(off.TriggeredRules)+len(c.off) > 0 {
					t.Fatalf("without the dry run the record names %v, want %v: the row does not test the tie", off.TriggeredRules, c.off)
				}
				if on.Decision != DecisionAudit || on.OriginalDecision != "" || !slices.Equal(on.TriggeredRules, c.on) {
					t.Fatalf("%s (was %q) %v; want a plain AUDIT %v", on.Decision, on.OriginalDecision, on.TriggeredRules, c.on)
				}
				var reasons, nodes []string
				for _, id := range c.on {
					reasons, nodes = append(reasons, "reason of "+id), append(nodes, "zz/"+id)
				}
				if !slices.Equal(on.Reasons, reasons) || !slices.Equal(on.TaxonomyRefs, nodes) {
					t.Errorf("reasons %v, nodes %v; want %v, %v", on.Reasons, on.TaxonomyRefs, reasons, nodes)
				}
				if on.Explanation != buildExplanation(on) {
					t.Errorf("the explanation is not this record's: %q", on.Explanation)
				}
				var want []analyzer.Note
				if c.noted != "" {
					want = []analyzer.Note{{Kind: analyzer.NoteDryRun, Rule: c.noted, Detail: c.reach}}
				}
				if got := dryRunNotes(on); !slices.Equal(got, want) {
					t.Errorf("dry_run notes %v, want %v", got, want)
				}
			})
		}
	}
}

// TestDryRunAuditTie_ABranchTheShellSkips pins a limit (ADR-034, "Not closed, a
// branch the shell skips"): the dry run follows `&&` after a command it cannot
// show to fail. It knows that `false` fails. It does not carry the exit status
// out of a child shell, so the text after `bash -c 'exit 1' &&` is recovered
// and its rule is named, though a real shell never runs it. A text rule names a
// skipped branch too (`false && zzinner`), so the record's standard is "the
// command line holds this action", not "this ran".
//
// Closing it is a change to the dry run, where the same branch also raises a
// decision today. When that lands, the first row flips to want nothing.
func TestDryRunAuditTie_ABranchTheShellSkips(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := tieEngine(t, "enforce", DecisionAudit)
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"ksh -c 'exit 1' && ksh -c 'zz\\inner --go'", []string{"zz-inner"}}, // the pinned gap
		{"false && ksh -c 'zz\\inner --go'", nil},                            // a failure the dry run knows
		{"true && ksh -c 'zz\\inner --go'", []string{"zz-inner"}},            // the control: a branch that runs
		{"false && zzinner --go", []string{"zz-inner"}},                      // a text rule, as written
	} {
		if got := dryRunEval(e, c.cmd, DryRunStricter); got.Decision != DecisionAudit || !slices.Equal(got.TriggeredRules, c.want) {
			t.Errorf("%q: %s %v, want AUDIT %v", c.cmd, got.Decision, got.TriggeredRules, c.want)
		}
	}
}

// TestDryRunAuditTie_ExcludedCases: every pair that is not a plain AUDIT tie
// keeps the record it had. In the first group the as-written record stands,
// byte for byte; in the second the payload's reading is stricter and is the
// record alone, as before ADR-034.
func TestDryRunAuditTie_ExcludedCases(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	for _, c := range []struct {
		name, mode string
		def        Decision
		enforce    []string
		cmd        string
		decision   Decision
		original   Decision
		rules      []string
	}{
		{"audit-only, a lowered BLOCK as written", "audit-only", DecisionAudit, nil, "sh -c 'zz\\inner --go'", DecisionAudit, DecisionBlock, []string{"zz-outer-stop"}},
		{"audit-only, a lowered approval as written", "audit-only", DecisionAudit, nil, "dash -c 'zz\\inner --go'", DecisionAudit, DecisionRequireApproval, []string{"zz-outer-ask"}},
		{"audit-only, enforce_rules keeps the BLOCK", "audit-only", DecisionAudit, []string{"zz-outer-stop"}, "sh -c 'zz\\inner --go'", DecisionBlock, "", []string{"zz-outer-stop", EnforceRulesRuleID}},
		{"audit-only, enforce_rules lists a recorded rule", "audit-only", DecisionAudit, []string{"zz-inner"}, "sh -c 'zz\\inner --go'", DecisionAudit, DecisionBlock, []string{"zz-outer-stop"}},
		{"a BLOCK as written", "enforce", DecisionAudit, nil, "sh -c 'zz\\inner --go'", DecisionBlock, "", []string{"zz-outer-stop"}},
		{"an approval as written", "enforce", DecisionAudit, nil, "dash -c 'zz\\inner --go'", DecisionRequireApproval, "", []string{"zz-outer-ask"}},
		{"the template policy's approval default", "enforce", DecisionRequireApproval, nil, "ksh -c 'zz\\inner --go'", DecisionRequireApproval, "", nil},
		{"the same default in audit-only", "audit-only", DecisionRequireApproval, nil, "ksh -c 'zz\\inner --go'", DecisionAudit, DecisionRequireApproval, nil},
		{"an ALLOW payload", "enforce", DecisionAudit, nil, "bash -c 'zz\\allow --go'", DecisionAudit, "", []string{"zz-outer"}},
		{"ALLOW on both sides", "enforce", DecisionAudit, nil, "zsh -c 'zz\\allow --go'", DecisionAllow, "", []string{"zz-outer-allow"}},
	} {
		t.Run("as written stands/"+c.name, func(t *testing.T) {
			e := tieEngine(t, c.mode, c.def, c.enforce...)
			off, on := dryRunEval(e, c.cmd, DryRunOff), dryRunEval(e, c.cmd, DryRunStricter)
			if on.Decision != c.decision || on.OriginalDecision != c.original || !slices.Equal(on.TriggeredRules, c.rules) && len(on.TriggeredRules)+len(c.rules) > 0 {
				t.Fatalf("%s (was %q) %v; want %s (was %q) %v", on.Decision, on.OriginalDecision, on.TriggeredRules, c.decision, c.original, c.rules)
			}
			if !reflect.DeepEqual(on, off) {
				t.Errorf("the record changed:\n with    %+v\n without %+v", on, off)
			}
		})
	}
	for _, c := range []struct {
		name, mode string
		enforce    []string
		cmd        string
		decision   Decision
		original   Decision
		rules      []string
	}{
		{"audit-only, a lowered BLOCK in the payload", "audit-only", nil, "bash -c 'zz\\innerstop --go'", DecisionAudit, DecisionBlock, []string{"zz-inner-stop"}},
		{"audit-only, a lowered approval in the payload", "audit-only", nil, "bash -c 'zz\\innerask --go'", DecisionAudit, DecisionRequireApproval, []string{"zz-inner-ask"}},
		{"audit-only, enforce_rules keeps the payload's BLOCK", "audit-only", []string{"zz-inner-stop"}, "bash -c 'zz\\innerstop --go'", DecisionBlock, "", []string{"zz-inner-stop", EnforceRulesRuleID}},
		{"a BLOCK in the payload", "enforce", nil, "bash -c 'zz\\innerstop --go'", DecisionBlock, "", []string{"zz-inner-stop"}},
		{"an AUDIT payload under an ALLOW", "enforce", nil, "zsh -c 'zz\\inner --go'", DecisionAudit, "", []string{"zz-inner"}},
	} {
		t.Run("the payload decides/"+c.name, func(t *testing.T) {
			on := dryRunEval(tieEngine(t, c.mode, DecisionAudit, c.enforce...), c.cmd, DryRunStricter)
			if on.Decision != c.decision || on.OriginalDecision != c.original || !slices.Equal(on.TriggeredRules, c.rules) {
				t.Errorf("%s (was %q) %v; want %s (was %q) %v", on.Decision, on.OriginalDecision, on.TriggeredRules, c.decision, c.original, c.rules)
			}
		})
	}
}

// TestPlainAudit pins the condition itself: no engine result is an AUDIT with
// a keep today, so only this row holds that part of it.
func TestPlainAudit(t *testing.T) {
	for _, c := range []struct {
		name string
		r    EvalResult
		want bool
	}{
		{"AUDIT", EvalResult{Decision: DecisionAudit}, true},
		{"ALLOW", EvalResult{Decision: DecisionAllow}, false},
		{"REQUIRE_APPROVAL", EvalResult{Decision: DecisionRequireApproval}, false},
		{"BLOCK", EvalResult{Decision: DecisionBlock}, false},
		{"a lowered BLOCK", EvalResult{Decision: DecisionAudit, OriginalDecision: DecisionBlock}, false},
		{"a self-protection keep", EvalResult{Decision: DecisionAudit, kept: keptFor{why: "w"}}, false},
		{"an enforce_rules keep", EvalResult{Decision: DecisionAudit, kept: keptFor{by: EnforceRulesRuleID}}, false},
	} {
		if got := plainAudit(c.r); got != c.want {
			t.Errorf("%s: plainAudit = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestDryRunAuditTie_KillSwitch: with `analyzer: {dry_run: false}` the record
// is the one of the layer below, which ADR-034 does not touch, on the commands
// that gain a rule with the switch on.
func TestDryRunAuditTie_KillSwitch(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	for _, mode := range []string{"enforce", "audit-only"} {
		e := tieEngine(t, mode, DecisionAudit)
		for _, cmd := range []string{"ksh -c 'zz\\inner --go'", "bash -c 'zz\\inner --second'", "eval 'zz\\inner --go'", "echo 'zz\\inner --go' | $SHELL"} {
			e.SetDryRun(true)
			if on := e.Evaluate(cmd, nil); !hasRule(on.TriggeredRules, "zz-inner") || !hasDryRunNote(on) {
				t.Errorf("%s, %q: on by default the record names %v; want zz-inner and a note", mode, cmd, on.TriggeredRules)
			}
			e.SetDryRun(false)
			got, want := e.Evaluate(cmd, nil), withRulesBeneath(e.EvaluateLeadingComment(cmd, nil, nil, "", LeadingCommentSkip))
			if !reflect.DeepEqual(got, want) || hasRule(got.TriggeredRules, "zz-inner") || hasDryRunNote(got) {
				t.Errorf("%s, %q, switched off:\n got  %+v\n want %+v", mode, cmd, got, want)
			}
		}
	}
}

// TestWithRecoveredRules pins the parts of the merge no command above shows: a
// reason that belongs to no rule stays last, a rule both sides name is kept
// once with the record's own reason, and no backing array is written through.
func TestWithRecoveredRules(t *testing.T) {
	text := dryrun.Text{Reach: dryrun.Eval}
	rules, reasons, refs := make([]string, 1, 8), make([]string, 2, 8), make([]string, 1, 8)
	rules[0], refs[0] = "a", "n/a"
	reasons[0], reasons[1] = "reason a", "no rule's reason"
	kept := EvalResult{Decision: DecisionAudit, TriggeredRules: rules, Reasons: reasons, TaxonomyRefs: refs, Notes: make([]analyzer.Note, 0, 4)}
	got := withRecoveredRules(kept, EvalResult{
		Decision:       DecisionAudit,
		TriggeredRules: []string{"a", "b", "b", "c"},
		Reasons:        []string{"other reason a", "reason b", "again b"},
		TaxonomyRefs:   []string{"n/a", "", "n/b"},
	}, text)
	if !slices.Equal(got.TriggeredRules, []string{"a", "b", "c"}) ||
		!slices.Equal(got.Reasons, []string{"reason a", "reason b", "", "no rule's reason"}) ||
		!slices.Equal(got.TaxonomyRefs, []string{"n/a", "n/b"}) {
		t.Errorf("rules %q, reasons %q, nodes %q", got.TriggeredRules, got.Reasons, got.TaxonomyRefs)
	}
	if notes := dryRunNotes(got); len(notes) != 1 || notes[0].Rule != "b" {
		t.Errorf("notes %v; want one naming b, the first rule added", notes)
	}
	if rules[:2][1] != "" || reasons[:3][2] != "" || refs[:2][1] != "" || len(kept.Notes[:1][0].Kind) != 0 {
		t.Error("the merge wrote into the kept record's backing arrays")
	}
	if same := withRecoveredRules(kept, EvalResult{Decision: DecisionAudit, TriggeredRules: []string{"a"}, Reasons: []string{"x"}, TaxonomyRefs: []string{"n/z"}}, text); !reflect.DeepEqual(same, kept) {
		t.Errorf("nothing to add changed the record: %+v", same)
	}
	if before := got.RulesBeforeRecovered(); !slices.Equal(before, []string{"a"}) {
		t.Errorf("the rules before the merge are %q, want only a", before)
	}
	again := withRecoveredRules(got, EvalResult{Decision: DecisionAudit, TriggeredRules: []string{"d"}}, text)
	if before := again.RulesBeforeRecovered(); !slices.Equal(again.TriggeredRules, []string{"a", "b", "c", "d"}) || !slices.Equal(before, []string{"a"}) {
		t.Errorf("after a second text the record names %q and had %q before; want a b c d, and a", again.TriggeredRules, before)
	}
}

// TestDryRunAuditTie_RulesBeforeRecovered: a record says which of its rules it
// had before a tie added any, because the lane combiners keep a record by
// asking which lane names a rule (assembly.ShellVerdict). A name the dry run
// added must not answer for the lane: on a PowerShell call it took the receipt
// from the PowerShell lane's own rule, which main records (Opus pass 1). A
// recovered text that raised the decision is the record itself, as on main,
// so all of its rules count.
func TestDryRunAuditTie_RulesBeforeRecovered(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	for _, c := range []struct {
		name, cmd     string
		def           Decision
		rules, before []string
	}{
		{"every name was added", "ksh -c 'zz\\inner --go'", DecisionAudit, []string{"zz-inner"}, nil},
		{"one name was added", "bash -c 'zz\\inner --go'", DecisionAudit, []string{"zz-outer", "zz-inner"}, []string{"zz-outer"}},
		{"nothing was added", "bash -c 'zz\\nothing --go'", DecisionAudit, []string{"zz-outer"}, []string{"zz-outer"}},
		{"the recovered text raised the decision", "ksh -c 'zz\\inner --go'", DecisionAllow, []string{"zz-inner"}, []string{"zz-inner"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := dryRunEval(tieEngine(t, "enforce", c.def), c.cmd, DryRunStricter)
			if r.Decision != DecisionAudit || !slices.Equal(r.TriggeredRules, c.rules) {
				t.Fatalf("%s %v; want AUDIT %v", r.Decision, r.TriggeredRules, c.rules)
			}
			if before := r.RulesBeforeRecovered(); !slices.Equal(before, c.before) {
				t.Errorf("the rules before any were added are %v, want %v", before, c.before)
			}
		})
	}
}
