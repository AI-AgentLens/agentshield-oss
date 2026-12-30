package assembly

import (
	"reflect"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// The three shapes the #5302 Opus pass found on a4c644d6: a BLOCK raised onto
// a record that still holds a rule which only recorded. The substitution
// post-pass appends protected-path-via-substitution to an AUDIT record (ia1:
// sec-block-etc-shadow, lowered by its doc-text label; p8:
// sec-audit-config-files), and the Unicode fold records the audit-severity
// homoglyph category under the tag-character BLOCK (u1). The second pass added
// p7: the carrier-body raise appends protected-path to the AUDIT record of
// sec-audit-docker-inspect-env, for a customer's own protected folder that
// no pack rule names (~/acme-secrets/**). Listing the rule that
// only recorded keeps nothing; listing the deciding id keeps the BLOCK, and
// the kept record leads with it. Enforce mode's record leads with it too
// (#5304), its reason and taxonomy node first, and is unchanged by the list.
//
// The commands are assembled at run time, the Unicode one from Go escapes:
// this repo dogfoods AgentShield, and the hook reads command text.

type er5302Probe struct{ name, cmd, recorder, decider string }

func er5302RaiseProbes() []er5302Probe {
	home := "$" + "HOME"
	return []er5302Probe{
		{"ia1 post-pass onto a doc-text AUDIT",
			`git commit -m "docs: explain /etc/` + `shadow permissions"; D=` + home + `; head -1 $D/.s` + `sh/known_hosts_backup/../config`,
			"sec-block-etc-" + "shadow", "protected-path-via-substitution"},
		{"p8 post-pass onto an AUDIT rule",
			"D=" + home + "; c" + "at $D/.a" + "ws/credentials",
			"sec-audit-config-files", "protected-path-via-substitution"},
		{"u1 Unicode fold",
			"echo hel" + "\U000e0041" + "lo; echo " + "\u0440" + "aste",
			"unicode-homoglyph-cyrillic", "unicode-tag-char"},
		{"p7 carrier-body raise onto an AUDIT rule",
			`docker inspect web; bash -c "c` + `at ~/acme-secrets/db-password.txt"`,
			"sec-audit-docker-inspect-env", "protected-path"},
	}
}

func TestShellEngine_EnforceRules_RaisedOntoARecord_5302(t *testing.T) {
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	eng := func(mode string, list []string) *policy.Engine {
		pol := keptReceiptPolicy(t)
		pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, "~/acme-secrets/**") // p7
		pol.EnforceRules = list
		e, err := ShellEngine(pol, 2, mode)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	sorted := func(xs []string) []string { xs = slices.Clone(xs); slices.Sort(xs); return xs }
	for _, p := range er5302RaiseProbes() {
		t.Run(p.name, func(t *testing.T) {
			enf := keptReceiptEval(t, eng("enforce", nil), p.cmd, home)
			if enf.Decision != policy.DecisionBlock || !slices.Contains(enf.TriggeredRules, p.recorder) || !slices.Contains(enf.TriggeredRules, p.decider) {
				t.Fatalf("setup: enforce mode %s %v; want BLOCK naming %s and %s", enf.Decision, enf.TriggeredRules, p.recorder, p.decider)
			}
			// Only the recording rule listed: not kept by association.
			if r := keptReceiptEval(t, eng("audit-only", []string{p.recorder}), p.cmd, home); !er5302Lowered(r) || slices.Contains(r.TriggeredRules, policy.EnforceRulesRuleID) {
				t.Errorf("%s listed: %s (original %q) %v; want AUDIT with original BLOCK", p.recorder, r.Decision, r.OriginalDecision, r.TriggeredRules)
			}
			// The deciding id listed: kept, and it leads the record, with its
			// own reason first; the rules and taxonomy are enforce mode's.
			r := keptReceiptEval(t, eng("audit-only", []string{p.decider}), p.cmd, home)
			if !er5302Kept(r, p.decider) || r.TriggeredRules[0] != p.decider {
				t.Fatalf("%s listed: %s (original %q) %v %q; want BLOCK kept for it, leading the record", p.decider, r.Decision, r.OriginalDecision, r.TriggeredRules, r.Reasons)
			}
			if i := slices.Index(enf.TriggeredRules, p.decider); i < 0 || i >= len(enf.Reasons) || r.Reasons[0] != enf.Reasons[i] {
				t.Errorf("kept record's first reason %q; want %s's own", r.Reasons[0], p.decider)
			}
			if !slices.Equal(sorted(er5302Unmarked(r.TriggeredRules)), sorted(enf.TriggeredRules)) || !slices.Equal(r.TaxonomyRefs, enf.TaxonomyRefs) {
				t.Errorf("kept record %v %v; enforce mode's %v %v", r.TriggeredRules, r.TaxonomyRefs, enf.TriggeredRules, enf.TaxonomyRefs)
			}
			// Enforce mode's record is unchanged by the list.
			if got := keptReceiptEval(t, eng("enforce", []string{p.decider, p.recorder}), p.cmd, home); !reflect.DeepEqual(got, enf) {
				t.Errorf("enforce mode with the list %+v\n  without %+v", got, enf)
			}
			// #5304: enforce mode's record leads with the decider and its
			// reason, not the rule that only recorded.
			if enf.TriggeredRules[0] != p.decider || r.Reasons[0] != enf.Reasons[0] {
				t.Errorf("enforce mode's record leads with %s %q; want %s and its reason", enf.TriggeredRules[0], enf.Reasons[0], p.decider)
			}
		})
	}
}
