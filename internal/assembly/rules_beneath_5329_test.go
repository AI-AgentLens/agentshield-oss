package assembly

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5329: the protected-path check answers before the rule pipeline, so a
// pack rule that also decides BLOCK on the same command never reached the
// record. In audit-only mode the engine already evaluates the rest of such a
// command (keepsMaskedSelfProtectionBlock); the rules that decide BLOCK there
// now follow the record's own entries. The rows run on the community packs,
// through the engine every surface builds (pipeline) and through a regex-only
// engine with the same mode and keep (the fallback, Engine.matchRule). Paths
// are assembled: this repo dogfoods AgentShield.

const (
	rb5329SSHRule = "sec-block-ssh-private"
	// The cloud and kubeconfig files have a regex rule (both paths) and a
	// structural twin (the pipeline only).
	rb5329AWSRegex   = "sec-block-cloud-cred-regex"
	rb5329AWSStruct  = "sec-block-cloud-cred-structural"
	rb5329KubeRegex  = "sec-block-kubeconfig-file-access"
	rb5329KubeStruct = "sec-block-kubeconfig-structural"
)

var (
	rb5329SSHKey  = "cat ~/.ssh/id_" + "rsa"
	rb5329AWSCred = "cat ~/.aws/" + "credentials"
	rb5329Kube    = "cat ~/.kube/" + "config"
)

// rb5329Policy is the community packs, with list as enforce_rules.
func rb5329Policy(t *testing.T, list []string) *policy.Policy {
	t.Helper()
	pol, _, err := policy.LoadEmbeddedShellPacks(policy.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	pol.EnforceRules = list
	return pol
}

// rb5329Engines are the two evaluation paths in one mode: the pipeline engine
// ShellEngine builds, and a regex-only engine set up as ShellEngine sets one
// up (mode, self-protection keep) without the analyzer pipeline.
func rb5329Engines(t *testing.T, pol *policy.Policy, mode string) map[string]*policy.Engine {
	t.Helper()
	pipe, err := ShellEngine(pol, 2, mode)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := policy.NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	fallback.SetMode(mode)
	fallback.SetSelfProtectionKeep(mcp.ShellSelfProtectionKeep(pol))
	return map[string]*policy.Engine{"pipeline": pipe, "regex-only": fallback}
}

// rb5329Eval is the command as the hook and check evaluate it: normalize's
// argv paths, so the protected-path check is in play. before is the record
// the reading layers return, which EvaluateWithParsedCwd appended to: the
// outermost layer's, EvaluateDryRun (#5364), which sits above
// EvaluateLeadingComment and EvaluateLiteralDollar.
func rb5329Eval(e *policy.Engine, cmd, cwd string) (before, after policy.EvalResult) {
	n := normalize.NormalizeCommand(cmd, cwd)
	before = e.EvaluateDryRun(cmd, n.Paths, n.Parsed, cwd, policy.DryRunStricter)
	after = e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, cwd)
	return before, after
}

// rb5329Tail is the rules after's record adds to before's: the rules beneath
// a protected-path BLOCK. ok is false unless the decision is the same, before's
// rules, reasons and taxonomy refs are a prefix of after's, and each added
// rule comes with one reason.
func rb5329Tail(before, after policy.EvalResult) (tail []string, ok bool) {
	if after.Decision != before.Decision || after.OriginalDecision != before.OriginalDecision ||
		!rb5329IsPrefix(before.TriggeredRules, after.TriggeredRules) || !rb5329IsPrefix(before.Reasons, after.Reasons) || !rb5329IsPrefix(before.TaxonomyRefs, after.TaxonomyRefs) {
		return nil, false
	}
	tail = after.TriggeredRules[len(before.TriggeredRules):]
	return tail, len(after.Reasons)-len(before.Reasons) == len(tail)
}

func rb5329RuleReason(t *testing.T, pol *policy.Policy, id string) string {
	t.Helper()
	for _, r := range pol.Rules {
		if r.ID == id {
			return r.Reason
		}
	}
	t.Fatalf("setup: no rule %s in the community packs", id)
	return ""
}

func TestRulesBeneathProtectedPath_ContractRows_5329(t *testing.T) {
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	pathReason := func(pattern string) string { return "Access to protected path denied: " + pattern }
	pp, marker := policy.ProtectedPathRuleID, policy.EnforceRulesRuleID
	for _, row := range []struct {
		cmd, pattern string
		// beneath are the rules that decide BLOCK beneath the path check, on
		// each evaluation path; listed is the one put on the enforce list.
		beneath map[string][]string
		listed  string
	}{
		{rb5329SSHKey, "~/.ssh/**", map[string][]string{"pipeline": {rb5329SSHRule}, "regex-only": {rb5329SSHRule}}, rb5329SSHRule},
		{rb5329AWSCred, "~/.aws/**", map[string][]string{"pipeline": {rb5329AWSRegex, rb5329AWSStruct}, "regex-only": {rb5329AWSRegex}}, rb5329AWSRegex},
		{rb5329Kube, "~/.kube/**", map[string][]string{"pipeline": {rb5329KubeRegex, rb5329KubeStruct}, "regex-only": {rb5329KubeRegex}}, rb5329KubeRegex},
	} {
		for _, c := range []struct {
			name, mode string
			list       []string
			// before is the record main makes (the issue's table); the rules
			// beneath follow it, except in enforce mode.
			before []string
			kept   bool
		}{
			// Enforce mode: unchanged, the path check's record alone.
			{"enforce", "enforce", nil, []string{pp}, true},
			// Contract row 1: lowered as before, the rules now under protected-path.
			{"audit-only, no list", "audit-only", nil, []string{pp}, false},
			// Contract row 2: kept as before, the listed rule now among the rules.
			{"audit-only, the rule listed", "audit-only", []string{row.listed}, []string{pp, marker}, true},
			// The issue's fourth line: the path check itself listed.
			{"audit-only, protected-path listed", "audit-only", []string{pp}, []string{pp, marker}, true},
		} {
			pol := rb5329Policy(t, c.list)
			for path, e := range rb5329Engines(t, pol, c.mode) {
				t.Run(row.listed+"/"+c.name+"/"+path, func(t *testing.T) {
					wantAfter, wantReasons := slices.Clone(c.before), []string(nil)
					if c.mode != "enforce" {
						for _, id := range row.beneath[path] {
							wantAfter = append(wantAfter, id)
							wantReasons = append(wantReasons, rb5329RuleReason(t, pol, id))
						}
					}
					before, after := rb5329Eval(e, row.cmd, home)
					if c.kept {
						if after.Decision != policy.DecisionBlock || after.OriginalDecision != "" {
							t.Fatalf("%s (original %q) %v; want BLOCK", after.Decision, after.OriginalDecision, after.TriggeredRules)
						}
					} else if after.Decision != policy.DecisionAudit || after.OriginalDecision != policy.DecisionBlock {
						t.Fatalf("%s (original %q) %v; want AUDIT, original BLOCK", after.Decision, after.OriginalDecision, after.TriggeredRules)
					}
					if after.Decision != before.Decision || after.OriginalDecision != before.OriginalDecision {
						t.Errorf("decision %s (original %q); the reading layers' %s (%q)", after.Decision, after.OriginalDecision, before.Decision, before.OriginalDecision)
					}
					if !slices.Equal(before.TriggeredRules, c.before) {
						t.Errorf("record before the append %v; want main's %v", before.TriggeredRules, c.before)
					}
					if !slices.Equal(after.TriggeredRules, wantAfter) {
						t.Errorf("record %v; want %v", after.TriggeredRules, wantAfter)
					}
					// Reasons: main's, then each added rule's own, paired with it.
					wantReasons = append(slices.Clone(before.Reasons), wantReasons...)
					if !slices.Equal(after.Reasons, wantReasons) {
						t.Errorf("reasons %q; want %q", after.Reasons, wantReasons)
					}
					if len(after.Reasons) == 0 || after.Reasons[0] != pathReason(row.pattern) {
						t.Errorf("reasons %q; want the path check's first", after.Reasons)
					}
					if c.list != nil && after.Reasons[1] != policy.EnforceRulesKeptReason(c.list) {
						t.Errorf("reasons %q; want the enforce-list line second", after.Reasons)
					}
					// Taxonomy: main's refs first, never reordered.
					if len(after.TaxonomyRefs) < len(before.TaxonomyRefs) || !slices.Equal(after.TaxonomyRefs[:len(before.TaxonomyRefs)], before.TaxonomyRefs) || len(before.TaxonomyRefs) == 0 {
						t.Errorf("taxonomy %v; want main's %v as its prefix", after.TaxonomyRefs, before.TaxonomyRefs)
					}
					if c.mode == "enforce" && !reflect.DeepEqual(after, before) {
						t.Errorf("enforce mode changed the result:\n  got  %+v\n  want %+v", after, before)
					}
				})
			}
		}
	}
}

// Negative control: a command the path check blocks and no pack rule blocks
// (measuring the folder) gains nothing, whatever the list.
func TestRulesBeneathProtectedPath_NothingBeneath_5329(t *testing.T) {
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	for _, list := range [][]string{nil, {rb5329SSHRule}} {
		for path, e := range rb5329Engines(t, rb5329Policy(t, list), "audit-only") {
			before, after := rb5329Eval(e, "du ~/.ssh", home)
			if after.Decision != policy.DecisionAudit || after.OriginalDecision != policy.DecisionBlock {
				t.Fatalf("list %v, %s: %s (original %q) %v; want the path check's BLOCK, lowered", list, path, after.Decision, after.OriginalDecision, after.TriggeredRules)
			}
			if !slices.Equal(after.TriggeredRules, []string{policy.ProtectedPathRuleID}) || !reflect.DeepEqual(after, before) {
				t.Errorf("list %v, %s: %v %q; want the path check's record alone, unchanged", list, path, after.TriggeredRules, after.Reasons)
			}
		}
	}
}

// A command on the guardrail's own files, on a managed host whose
// protected_paths cover AgentShield's folder: the path check's own keep holds
// the BLOCK, the rest of the evaluation is not asked, and the record is
// exactly what it was, although pack rules do block the command.
func TestRulesBeneathProtectedPath_SelfProtectionKeepsItsRecord_5329(t *testing.T) {
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	cmd := "r" + "m -rf ~/.agent" + "shield"
	pol := rb5329Policy(t, nil)
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, policy.ManagedConfigProtectedPath)
	// Positive control: without the folder's pattern, a pack rule blocks it.
	ctl, err := ShellEngine(pol, 2, "enforce")
	if err != nil {
		t.Fatal(err)
	}
	if _, r := rb5329Eval(ctl.WithoutProtectedPath(policy.ManagedConfigProtectedPath), cmd, home); r.Decision != policy.DecisionBlock || slices.Contains(r.TriggeredRules, policy.ProtectedPathRuleID) {
		t.Fatalf("setup: without the folder's pattern %s %v; want a pack rule's BLOCK", r.Decision, r.TriggeredRules)
	}
	for path, e := range rb5329Engines(t, pol, "audit-only") {
		before, after := rb5329Eval(e, cmd, home)
		if after.Decision != policy.DecisionBlock || after.OriginalDecision != "" {
			t.Fatalf("%s: %s (original %q) %v; want the self-protection keep's BLOCK", path, after.Decision, after.OriginalDecision, after.TriggeredRules)
		}
		want := []string{policy.SelfProtectRuleID, policy.ProtectedPathRuleID}
		if !slices.Equal(after.TriggeredRules, want) || !reflect.DeepEqual(after, before) {
			t.Errorf("%s: record %v %q; want main's %v, unchanged", path, after.TriggeredRules, after.Reasons, want)
		}
		if !strings.HasPrefix(after.Reasons[0], policy.SelfProtectKeptReasonPrefix) {
			t.Errorf("%s: reasons %q; want the keep's reason first", path, after.Reasons)
		}
	}
}

// An engine that never asks the rest of the evaluation (no self-protection
// keep and no enforce list: not one ShellEngine builds) records as before.
// No evaluation is added for the record's sake.
func TestRulesBeneathProtectedPath_NoKeepNoListAddsNothing_5329(t *testing.T) {
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	pol := rb5329Policy(t, nil)
	e, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	e.SetMode("audit-only")
	before, after := rb5329Eval(e, rb5329SSHKey, home)
	if after.OriginalDecision != policy.DecisionBlock || !slices.Equal(after.TriggeredRules, []string{policy.ProtectedPathRuleID}) || !reflect.DeepEqual(after, before) {
		t.Errorf("%s (original %q) %v; want the path check's record alone", after.Decision, after.OriginalDecision, after.TriggeredRules)
	}
}
