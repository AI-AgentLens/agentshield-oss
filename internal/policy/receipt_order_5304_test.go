package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5304 and #5374: a BLOCK's record leads with a rule that decided it, its
// reason and its taxonomy node with it. The SaaS credits an event to its first
// rule (rule_id) and reads its first node, and the attestation receipt maps
// that node to controls. Order only: no decision changes, and every rule,
// reason and node on the record is the one main recorded.
//
// The policy is the Go default with test-local rules, so each row is decided
// by the layer it names and nothing else.

const (
	ro5304Via          = "protected-path-via-substitution"
	ro5304AuditNode    = "zz5304/audit-node"
	ro5304ListedNode   = "zz5304/listed-node"
	ro5304UnlistedNode = "zz5304/unlisted-node"
)

func ro5304Policy() *Policy {
	pol := DefaultPolicy()
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, "~/zz5304/**")
	pol.Rules = append(pol.Rules,
		Rule{ID: "zz5304-audit", Match: Match{CommandRegex: `\becho\s+zz5304mark\b`}, Decision: DecisionAudit, Reason: "zz5304 audit reason", Taxonomy: ro5304AuditNode},
		Rule{ID: "zz5304-unlisted", Match: Match{CommandRegex: `\bcat\s+~/\.zz5304cred\b`}, Decision: DecisionBlock, Reason: "zz5304 unlisted reason", Taxonomy: ro5304UnlistedNode},
		Rule{ID: "zz5304-listed", Match: Match{CommandRegex: `\btouch\s+~/\.zz5304sp\b`}, Decision: DecisionBlock, Reason: "zz5304 listed reason", Taxonomy: ro5304ListedNode},
	)
	return pol
}

type ro5304Env struct {
	pol *Policy
	cwd string
}

func newRO5304Env(t *testing.T, edit func(*Policy)) ro5304Env {
	t.Helper()
	home := absPath("/zzhome/zzme")
	testhome.Set(t, home)
	t.Cleanup(SetTildeAccountLookupForTest(func() (string, string) { return "zzme", home }))
	pol := ro5304Policy()
	if edit != nil {
		edit(pol)
	}
	return ro5304Env{pol: pol, cwd: absPath("/zzwork")}
}

func (env ro5304Env) engine(t *testing.T, pipeline bool, mode string, list ...string) *Engine {
	t.Helper()
	p := clonePolicy(env.pol)
	p.EnforceRules = list
	var e *Engine
	var err error
	if pipeline {
		e, err = NewEngineWithAnalyzers(p, 2)
	} else {
		e, err = NewEngine(p)
	}
	if err != nil {
		t.Fatal(err)
	}
	e.SetMode(mode)
	return e
}

// eval is the production entry point, with normalize's paths and parse, as
// the hook and `agentshield check` call it.
func (env ro5304Env) eval(e *Engine, cmd string) EvalResult {
	n := normalize.NormalizeCommand(cmd, env.cwd)
	return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, env.cwd)
}

// The issue's shapes: a layer raises to BLOCK onto a record whose rules only
// recorded. On main each led with the rule that only recorded and its node.
func TestRaisedBlock_LeadsWithItsDecider_5304(t *testing.T) {
	env := newRO5304Env(t, nil)
	home := "$" + "HOME"
	for _, tc := range []struct {
		name, cmd      string
		pipelineOnly   bool // the substitution post-pass needs the analyzer pipeline
		lead           string
		leadReason     string // a substring of the lead's reason
		leadNode       string
		recorded       string // the rule that only recorded, after the lead
		recordedNode   string
		recordedReason string
	}{
		{
			name: "substitution post-pass onto an AUDIT record",
			cmd:  "echo zz5304mark; D=" + home + "; c" + "at $D/zz5304/k", pipelineOnly: true,
			lead: ro5304Via, leadReason: "resolved via variable substitution", leadNode: ProtectedPathNode,
			recorded: "zz5304-audit", recordedNode: ro5304AuditNode, recordedReason: "zz5304 audit reason",
		},
		{
			name: "carrier-body raise onto an AUDIT record",
			cmd:  `echo zz5304mark; bash -c "c` + `at ~/zz5304/k"`,
			lead: ProtectedPathRuleID, leadReason: "Access to protected path denied", leadNode: ProtectedPathNode,
			recorded: "zz5304-audit", recordedNode: ro5304AuditNode, recordedReason: "zz5304 audit reason",
		},
		{
			name: "Unicode fold: an audit-severity category before a block one",
			cmd:  "echo " + "р" + "aste; echo hel" + "​" + "lo",
			lead: "unicode-zero-width", leadReason: "Zero-width", leadNode: mustUnicodeNode(t, "unicode-zero-width"),
			recorded: "unicode-homoglyph-cyrillic", recordedReason: "Cyrillic",
		},
	} {
		for _, pipeline := range []bool{true, false} {
			if !pipeline && tc.pipelineOnly {
				continue
			}
			label := tc.name + map[bool]string{true: " (pipeline)", false: " (regex-only)"}[pipeline]
			t.Run(label, func(t *testing.T) {
				r := env.eval(env.engine(t, pipeline, "enforce"), tc.cmd)
				if r.Decision != DecisionBlock {
					t.Fatalf("decided %s %v; want BLOCK", r.Decision, r.TriggeredRules)
				}
				if len(r.TriggeredRules) < 2 || r.TriggeredRules[0] != tc.lead || r.TriggeredRules[1] != tc.recorded {
					t.Fatalf("rules %v; want %s first, then %s", r.TriggeredRules, tc.lead, tc.recorded)
				}
				if len(r.Reasons) < 2 || !strings.Contains(r.Reasons[0], tc.leadReason) || !strings.Contains(r.Reasons[1], tc.recordedReason) {
					t.Errorf("reasons %q; want the lead's (%q) first, then the recorded rule's (%q)", r.Reasons, tc.leadReason, tc.recordedReason)
				}
				if len(r.TaxonomyRefs) == 0 || r.TaxonomyRefs[0] != tc.leadNode {
					t.Errorf("taxonomy %v; want the lead's node %s first", r.TaxonomyRefs, tc.leadNode)
				}
				if tc.recordedNode != "" && !slices.Contains(r.TaxonomyRefs, tc.recordedNode) {
					t.Errorf("taxonomy %v; want the recorded rule's node %s kept", r.TaxonomyRefs, tc.recordedNode)
				}
			})
		}
	}
}

func mustUnicodeNode(t *testing.T, id string) string {
	t.Helper()
	n, ok := unicodeTaxonomyRef(id)
	if !ok {
		t.Fatalf("no node for %s", id)
	}
	return n
}

// A BLOCK whose record is all deciders keeps main's order: a raise onto a
// BLOCK adds its rule after the pipeline's, and the combiner's order stands.
func TestRaisedBlock_OntoABlockKeepsTheOrder_5304(t *testing.T) {
	env := newRO5304Env(t, nil)
	home := "$" + "HOME"
	r := env.eval(env.engine(t, true, "enforce"), "c"+"at ~/.zz5304cred/k; D="+home+"; c"+"at $D/zz5304/k")
	if r.Decision != DecisionBlock || !slices.Equal(r.TriggeredRules, []string{"zz5304-unlisted", ro5304Via}) {
		t.Fatalf("decided %s %v; want BLOCK [zz5304-unlisted %s]", r.Decision, r.TriggeredRules, ro5304Via)
	}
	if !slices.Equal(r.TaxonomyRefs, []string{ro5304UnlistedNode, ProtectedPathNode}) {
		t.Errorf("taxonomy %v; want [%s %s]", r.TaxonomyRefs, ro5304UnlistedNode, ProtectedPathNode)
	}
}

// The issue comment: a BLOCK enforce_rules kept moved its rules and reasons
// but not its taxonomy, so the kept record still led with the recorded rule's
// node. Now the kept record is enforce mode's, then the marker, and both lead
// with the decider's node.
func TestKeptRecord_TaxonomyLeadsWithTheDecider_5304(t *testing.T) {
	env := newRO5304Env(t, nil)
	cmd := "echo zz5304mark; D=" + "$" + "HOME; c" + "at $D/zz5304/k"
	enf := env.eval(env.engine(t, true, "enforce"), cmd)
	kept := env.eval(env.engine(t, true, "audit-only", ro5304Via), cmd)
	if kept.Decision != DecisionBlock || kept.OriginalDecision != "" {
		t.Fatalf("audit-only with %s listed: %s (original %q) %v; want a kept BLOCK", ro5304Via, kept.Decision, kept.OriginalDecision, kept.TriggeredRules)
	}
	wantRules := append(slices.Clone(enf.TriggeredRules), EnforceRulesRuleID)
	wantReasons := append(slices.Clone(enf.Reasons), EnforceRulesKeptReason([]string{ro5304Via}))
	if !slices.Equal(kept.TriggeredRules, wantRules) || !slices.Equal(kept.Reasons, wantReasons) || !slices.Equal(kept.TaxonomyRefs, enf.TaxonomyRefs) {
		t.Errorf("kept record %v %q %v; want enforce mode's %v %q %v, then the marker", kept.TriggeredRules, kept.Reasons, kept.TaxonomyRefs, enf.TriggeredRules, enf.Reasons, enf.TaxonomyRefs)
	}
	if len(kept.TaxonomyRefs) == 0 || kept.TaxonomyRefs[0] != ProtectedPathNode {
		t.Errorf("kept taxonomy %v; want %s first", kept.TaxonomyRefs, ProtectedPathNode)
	}
}

// #5374: under audit-only with enforce_rules, two readings of one command tie
// at BLOCK, the layer returns the as-written reading (downgraded), and the
// listed rule decided only in the other reading, which the list kept. The
// home-tilde reading alone expands `~zzme/`. On main the record named the
// as-written rule alone, under a marker naming a rule not on it.
func TestKeptOnTie_LeadsWithTheListedRule_5374(t *testing.T) {
	env := newRO5304Env(t, nil)
	cmd := "c" + "at ~/.zz5304cred/k; touch ~zzme/.zz5304sp"

	enf := env.eval(env.engine(t, true, "enforce"), cmd)
	if enf.Decision != DecisionBlock || !slices.Equal(enf.TriggeredRules, []string{"zz5304-unlisted"}) {
		t.Fatalf("enforce: %s %v; want BLOCK on the as-written reading's rule alone", enf.Decision, enf.TriggeredRules)
	}

	kept := env.eval(env.engine(t, true, "audit-only", "zz5304-listed"), cmd)
	if kept.Decision != DecisionBlock || kept.OriginalDecision != "" {
		t.Fatalf("audit-only, listed: %s (original %q) %v; want a kept BLOCK", kept.Decision, kept.OriginalDecision, kept.TriggeredRules)
	}
	wantRules := []string{"zz5304-listed", "zz5304-unlisted", EnforceRulesRuleID}
	wantReasons := []string{"zz5304 listed reason", "zz5304 unlisted reason", EnforceRulesKeptReason([]string{"zz5304-listed"})}
	if !slices.Equal(kept.TriggeredRules, wantRules) || !slices.Equal(kept.Reasons, wantReasons) {
		t.Errorf("kept record %v %q; want %v %q", kept.TriggeredRules, kept.Reasons, wantRules, wantReasons)
	}
	if !slices.Equal(kept.TaxonomyRefs, []string{ro5304ListedNode, ro5304UnlistedNode}) {
		t.Errorf("kept taxonomy %v; want the listed rule's node first, then the picked reading's", kept.TaxonomyRefs)
	}

	// Controls: a listed rule that decided in the returned reading keeps its
	// record as it was, and with no list the BLOCK is lowered as before.
	own := env.eval(env.engine(t, true, "audit-only", "zz5304-unlisted"), cmd)
	if own.Decision != DecisionBlock || !slices.Equal(own.TriggeredRules, []string{"zz5304-unlisted", EnforceRulesRuleID}) {
		t.Errorf("audit-only, the returned reading's rule listed: %s %v; want BLOCK [zz5304-unlisted %s]", own.Decision, own.TriggeredRules, EnforceRulesRuleID)
	}
	lowered := env.eval(env.engine(t, true, "audit-only"), cmd)
	if lowered.Decision != DecisionAudit || lowered.OriginalDecision != DecisionBlock || !slices.Equal(lowered.TriggeredRules, enf.TriggeredRules) {
		t.Errorf("audit-only, no list: %s (original %q) %v; want AUDIT, original BLOCK, enforce mode's rules", lowered.Decision, lowered.OriginalDecision, lowered.TriggeredRules)
	}
}

// #5374, the other reading a protected-path BLOCK that the rest of its own
// evaluation kept for the listed rule (#4429): its record names only the path
// rule, and the listed rule is among the rules beneath it (#5329), which the
// record gets only after every reading layer has picked. On main the tie
// dropped the listed rule from the record altogether.
func TestKeptOnTie_ListedRuleBeneathAPathBlock_5374(t *testing.T) {
	env := newRO5304Env(t, func(p *Policy) { p.Defaults.ProtectedPaths = append(p.Defaults.ProtectedPaths, "~/.zz5304cred/**") })
	cmd := "c" + "at ~/.zz5304cred/k; touch ~zzme/.zz5304sp"
	kept := env.eval(env.engine(t, true, "audit-only", "zz5304-listed"), cmd)
	if kept.Decision != DecisionBlock || kept.OriginalDecision != "" {
		t.Fatalf("audit-only, listed: %s (original %q) %v; want a kept BLOCK", kept.Decision, kept.OriginalDecision, kept.TriggeredRules)
	}
	if len(kept.TriggeredRules) == 0 || kept.TriggeredRules[0] != "zz5304-listed" || kept.Reasons[0] != "zz5304 listed reason" ||
		!slices.Contains(kept.TriggeredRules, ProtectedPathRuleID) || !slices.Contains(kept.TriggeredRules, EnforceRulesRuleID) {
		t.Errorf("kept record %v %q; want the listed rule first with its reason, then the path rule and the marker", kept.TriggeredRules, kept.Reasons)
	}
	if len(kept.TaxonomyRefs) == 0 || kept.TaxonomyRefs[0] != ro5304ListedNode {
		t.Errorf("kept taxonomy %v; want %s first", kept.TaxonomyRefs, ro5304ListedNode)
	}
}
