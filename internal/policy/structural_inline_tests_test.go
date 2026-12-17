package policy

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// parsedInlineBaseline lists the inline cases of parsed rules that fail today.
var parsedInlineBaseline = filepath.Join("testdata", "parsed_rule_inline_tests_baseline.txt")

// hasPowerShellMatch reports whether a rule is read by the PowerShell lane.
// TestPowerShellRuleYAMLTests grades those rules' inline cases there; the
// POSIX engine does not read them (TestPowerShellRules_NeverFireInThePOSIXLane).
func hasPowerShellMatch(m Match) bool {
	return m.PowerShell != nil || m.PowerShellCalls != nil || len(m.PowerShellStrings) > 0
}

// diffInlineBaseline compares the failing inline cases with the baseline.
// missing are failures the baseline does not list; stale are baseline lines
// whose case passes now (or whose rule is gone).
func diffInlineBaseline(failing, baseline map[string]bool) (missing, stale []string) {
	for k := range failing {
		if !baseline[k] {
			missing = append(missing, k)
		}
	}
	for k := range baseline {
		if !failing[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	return missing, stale
}

// readInlineBaseline reads `rule-id<TAB>TP-n` lines into "rule-id TP-n" keys.
func readInlineBaseline(t *testing.T, path string) map[string]bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open baseline: %v", err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			t.Errorf("baseline line %q: want rule-id<TAB>case", line)
			continue
		}
		key := parts[0] + " " + parts[1]
		if out[key] {
			t.Errorf("baseline lists %q twice", key)
		}
		out[key] = true
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	return out
}

// TestParsedRuleInlineTests grades the inline tp:/tn: lists of the shell rules
// TestRuleYAMLTests skips: structural, semantic, dataflow and stateful rules
// with no regex, prefix or exact match. It replaces the warn-only
// TestStructuralRuleInlineTests_Measure (#4037), which logged its failures and
// passed: a parsed rule whose own true positive never fired kept a green
// build. On 2026-12-08 that was 17 cases on 11 rules.
//
// It matters more from #5288 on, where a new BLOCK rule must be a parsed rule:
// a lane that writes one needs its inline cases to be a real check.
//
// A TP passes when the rule id is among the full pipeline's TriggeredRules, a
// TN when it is not; both go through NewEngineWithAnalyzers, the construction
// the hook uses. The known failures are listed in the baseline, which only
// shrinks: a failing case missing from it fails, and so does a line whose
// case passes now.
func TestParsedRuleInlineTests(t *testing.T) {
	// The baseline names premium rules, which the open-source tree does not carry.
	ossbuild.SkipPremiumSized(t)
	rules := loadAllRules(t)
	engine, err := NewEngineWithAnalyzers(&Policy{Rules: rules}, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}

	var graded, tpTotal, tnTotal int
	failing := map[string]bool{}
	detail := map[string]string{}
	for _, rule := range rules {
		if rule.Tests == nil || strings.HasPrefix(rule.ID, "mcp-") {
			continue
		}
		if rule.Match.CommandRegex != "" || rule.Match.CommandExact != "" || len(rule.Match.CommandPrefix) > 0 {
			continue // TestRuleYAMLTests grades these
		}
		if hasPowerShellMatch(rule.Match) {
			continue // TestPowerShellRuleYAMLTests grades these
		}
		if len(rule.Tests.TP)+len(rule.Tests.TN) == 0 {
			continue
		}
		graded++
		fired := func(cmd string) bool {
			for _, id := range engine.Evaluate(cmd, nil).TriggeredRules {
				if id == rule.ID {
					return true
				}
			}
			return false
		}
		for i, cmd := range rule.Tests.TP {
			tpTotal++
			if !fired(cmd) {
				key := fmt.Sprintf("%s TP-%d", rule.ID, i+1)
				failing[key] = true
				detail[key] = "did not fire: " + cmd
			}
		}
		for i, cmd := range rule.Tests.TN {
			tnTotal++
			if fired(cmd) {
				key := fmt.Sprintf("%s TN-%d", rule.ID, i+1)
				failing[key] = true
				detail[key] = "fired: " + cmd
			}
		}
	}

	// Vacuity floor: a low count means the loader or the skip filters broke,
	// not that the rules are clean.
	if graded < 80 {
		t.Fatalf("only %d parsed rules graded; expected 120+", graded)
	}
	baseline := readInlineBaseline(t, parsedInlineBaseline)
	missing, stale := diffInlineBaseline(failing, baseline)
	for _, k := range missing {
		t.Errorf("inline case %s %s\n  A parsed rule's tp: must fire that rule and its tn: must not. Fix the rule or the case. "+
			"For a program outside shellparse.IsSubcommandTool, `subcommand:` never matches: put the verb in args_any. "+
			"Do not add a line to %s (it only shrinks)", k, detail[k], parsedInlineBaseline)
	}
	for _, k := range stale {
		t.Errorf("baseline line %q passes now (or its rule is gone): delete it from %s so the baseline only shrinks",
			k, parsedInlineBaseline)
	}
	t.Logf("parsed-rule inline tests: %d rules, %d TP, %d TN graded; %d failing, %d baselined",
		graded, tpTotal, tnTotal, len(failing), len(baseline))
}

// TestParsedInlineGateCanFail makes the comparison red on purpose (#3130): a
// new failing case is reported, a baselined one is not, and a baseline line
// whose case passes now is reported stale.
func TestParsedInlineGateCanFail(t *testing.T) {
	failing := map[string]bool{"rule-a TP-1": true, "rule-b TN-2": true}
	baseline := map[string]bool{"rule-a TP-1": true, "rule-c TP-1": true}
	missing, stale := diffInlineBaseline(failing, baseline)
	if !equalStrings(missing, []string{"rule-b TN-2"}) {
		t.Errorf("missing = %v, want [rule-b TN-2]", missing)
	}
	if !equalStrings(stale, []string{"rule-c TP-1"}) {
		t.Errorf("stale = %v, want [rule-c TP-1]", stale)
	}
	if missing, stale := diffInlineBaseline(failing, failing); len(missing)+len(stale) != 0 {
		t.Errorf("identical sets reported missing %v, stale %v", missing, stale)
	}
}
