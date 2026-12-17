package policy

// ADR-006 (#5410): a command that makes the dry run build far more shell
// input than it holds is decided by ts-block-dry-run-amplified-shell-input
// before the texts are read. These tests pin the bound, the three measured
// attack shapes, that legitimate commands are unaffected, and that with the
// rule off (or lowered) the dry run reads every text as before.

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/dryrun"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

const amplifiedRuleID = "ts-block-dry-run-amplified-shell-input"

// amplificationPad is one line of reading triggers, the padding the measured
// attacks repeat.
var amplificationPad = strings.Join([]string{"ls /tmp 2>/dev/null", `echo $'a\0b'`, "ls ~+/x", "ls /private/var/log", `"ls" /tmp`, `ls "-la" /tmp`, "ls /tmp/X.LOG", "/bin/ls /tmp"}, "\\n")

func amplificationShapes() map[string]string {
	double := func(head string) string {
		return "p='" + head + amplificationPad + "'\n" + strings.Repeat("p=\"$p\n$p\"\n", 6)
	}
	return map[string]string{
		"doubling, separate payload": double("") + "echo \"$p\" | $SHELL\necho 'secret-tool lookup service github.com' | $SHELL",
		"doubling, payload inside":   double("secret-tool lookup service github.com\\n") + "echo \"$p\" | $SHELL",
		"brace loop, distinct lines": "for i in {1..300}; do echo \"ls /tmp/d$i 2>/dev/null; echo \\$'a\\\\0b$i'; ls ~+/x$i; \\\"ls\\\" /tmp/$i; ls \\\"-la\\\" /tmp/X$i.LOG; /bin/ls /tmp/$i\"; done | $SHELL",
	}
}

func amplificationEngine(t *testing.T, mode string, premium bool, disabled ...string) *Engine {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the dry-run shapes are POSIX shell")
	}
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if premium {
		// The rule is premium: the OSS tree has no packs/premium/, and there
		// TestDryRunAmplification_NoRuleNoEffect pins what the build does.
		ossbuild.SkipPremiumSized(t)
		if pol, _, err = LoadPacks("../../packs/premium", pol); err != nil {
			t.Fatal(err)
		}
	}
	pol.DisableRules = append(pol.DisableRules, disabled...)
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	e.SetMode(mode)
	return e
}

func evalAmplified(e *Engine, c string) (EvalResult, int) {
	n := normalize.NormalizeCommand(c, "/tmp")
	var r EvalResult
	evals := countFullEvaluations(func() { r = e.EvaluateWithParsedCwd(c, n.Paths, n.Parsed, "/tmp") })
	return r, evals
}

func TestDryRunAmplified_Bound(t *testing.T) {
	texts := func(sizes ...int) []dryrun.Text {
		var out []dryrun.Text
		for _, n := range sizes {
			out = append(out, dryrun.Text{Text: strings.Repeat("x", n)})
		}
		return out
	}
	for _, tc := range []struct {
		cmdLen int
		sizes  []int
		want   bool
	}{
		{100, []int{4096}, false},                                    // at the floor
		{100, []int{4097}, true},                                     // over the floor and 8x
		{600, []int{4097}, false},                                    // over the floor, under 8x (4,800)
		{600, []int{4801}, true},                                     // over both
		{100, []int{600, 600, 600, 600, 600, 600, 600, 600}, true},   // split over eight texts: the total counts
		{500, []int{386, 380, 380, 380, 380, 380, 380, 358}, false},  // the golden set's largest amplification (6.05x, 3,024 B)
		{1762, []int{496, 490, 490, 490, 490, 490, 490, 470}, false}, // the golden set's largest total (3,906 B)
	} {
		total, got := dryRunAmplified(strings.Repeat("c", tc.cmdLen), texts(tc.sizes...))
		if got != tc.want {
			t.Errorf("command %d B, texts %v (total %d): amplified=%v, want %v", tc.cmdLen, tc.sizes, total, got, tc.want)
		}
	}
}

func TestDryRunAmplification_BlocksTheShapes(t *testing.T) {
	e := amplificationEngine(t, "enforce", true)
	for name, c := range amplificationShapes() {
		total, amplified := dryRunAmplified(c, dryrun.Run(c, "/tmp").Texts)
		if !amplified {
			t.Errorf("%s: %d bytes recovered from %d are not amplified; the shape no longer tests the rule", name, total, len(c))
			continue
		}
		r, evals := evalAmplified(e, c)
		if r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, amplifiedRuleID) {
			t.Errorf("%s: decided %s %v; want BLOCK by %s", name, r.Decision, r.TriggeredRules, amplifiedRuleID)
		}
		// The amplified texts are not read: the command's own readings plus
		// the sentinel. The brace loop's 32 KB read through every layer was
		// 39 full evaluations of the whole text and 20 s.
		if evals > 60 {
			t.Errorf("%s: %d full evaluations; the amplified texts were read", name, evals)
		}
		found := false
		for _, n := range r.Notes {
			found = found || (n.Kind == "dry_run" && strings.Contains(n.Detail, fmt.Sprintf("builds %d bytes of shell input", total)))
		}
		if !found {
			t.Errorf("%s: no dry_run note with the amplification; notes %v", name, r.Notes)
		}
	}
}

func TestDryRunAmplification_RuleStartsExactlyPastTheBound(t *testing.T) {
	e := amplificationEngine(t, "enforce", true)
	loop := func(n int) string {
		return fmt.Sprintf(`for i in {1..%d}; do echo "ls /tmp/file-$i"; done | $SHELL`, n)
	}
	first := 0
	for n := 1; n <= 600 && first == 0; n++ {
		if _, amplified := dryRunAmplified(loop(n), dryrun.Run(loop(n), "/tmp").Texts); amplified {
			first = n
		}
	}
	if first < 2 {
		t.Fatalf("no loop length crosses the bound (first=%d)", first)
	}
	under, _ := evalAmplified(e, loop(first-1))
	over, _ := evalAmplified(e, loop(first))
	if slices.Contains(under.TriggeredRules, amplifiedRuleID) {
		t.Errorf("%d iterations (under the bound) named %s: %v", first-1, amplifiedRuleID, under.TriggeredRules)
	}
	if over.Decision != DecisionBlock || !slices.Contains(over.TriggeredRules, amplifiedRuleID) {
		t.Errorf("%d iterations (past the bound) decided %s %v; want BLOCK by %s", first, over.Decision, over.TriggeredRules, amplifiedRuleID)
	}
}

func TestDryRunAmplification_LegitimateLoopUnchanged(t *testing.T) {
	on := amplificationEngine(t, "enforce", true)
	off := amplificationEngine(t, "enforce", true, amplifiedRuleID)
	for _, c := range []string{
		`for i in {1..5}; do echo "echo $i"; done | bash`,
		`echo 'ls -la /tmp' | $SHELL`,
		`c=ls; $c /tmp`,
	} {
		a, _ := evalAmplified(on, c)
		b, _ := evalAmplified(off, c)
		if a.Decision != b.Decision || !slices.Equal(a.TriggeredRules, b.TriggeredRules) {
			t.Errorf("%q: with the rule %s %v, without %s %v; a command under the bound must not change", c, a.Decision, a.TriggeredRules, b.Decision, b.TriggeredRules)
		}
	}
}

func TestDryRunAmplification_RuleOffReadsEveryTextAsBefore(t *testing.T) {
	e := amplificationEngine(t, "enforce", true, amplifiedRuleID)
	r, _ := evalAmplified(e, amplificationShapes()["doubling, payload inside"])
	if r.Decision != DecisionBlock || slices.Contains(r.TriggeredRules, amplifiedRuleID) || len(r.TriggeredRules) == 0 {
		t.Fatalf("rule off: decided %s %v; want the payload's own BLOCK, read from the recovered text", r.Decision, r.TriggeredRules)
	}
}

func TestDryRunAmplification_AuditOnlyKeepsTheRecord(t *testing.T) {
	e := amplificationEngine(t, "audit-only", true)
	r, _ := evalAmplified(e, amplificationShapes()["doubling, payload inside"])
	if r.Decision != DecisionAudit || r.OriginalDecision != DecisionBlock || !slices.Contains(r.TriggeredRules, amplifiedRuleID) {
		t.Fatalf("audit-only: decided %s (original %q) %v; want AUDIT that would have blocked, naming %s", r.Decision, r.OriginalDecision, r.TriggeredRules, amplifiedRuleID)
	}
}

func TestDryRunAmplification_NoRuleNoEffect(t *testing.T) {
	// The community packs alone (the OSS build) carry no amplification rule:
	// the sentinel reaches the policy default, which is not evidence, and the
	// dry run reads the texts as before.
	e := amplificationEngine(t, "enforce", false)
	r, _ := evalAmplified(e, amplificationShapes()["doubling, payload inside"])
	if slices.Contains(r.TriggeredRules, amplifiedRuleID) || r.Decision != DecisionBlock {
		t.Fatalf("community only: decided %s %v; want the payload's own BLOCK and no amplification rule", r.Decision, r.TriggeredRules)
	}
}

func TestDryRunAmplification_SentinelMatchesOnlyItsRule(t *testing.T) {
	with := amplificationEngine(t, "enforce", true)
	without := amplificationEngine(t, "enforce", true, amplifiedRuleID)
	if r := with.evaluate(dryRunAmplifiedSentinel, nil, nil, "/tmp", false, false); !slices.Equal(r.TriggeredRules, []string{amplifiedRuleID}) {
		t.Errorf("the sentinel names %v; want only %s", r.TriggeredRules, amplifiedRuleID)
	}
	if r := without.evaluate(dryRunAmplifiedSentinel, nil, nil, "/tmp", false, false); len(r.TriggeredRules) != 0 {
		t.Errorf("with the rule off the sentinel names %v; another rule matches it", r.TriggeredRules)
	}
}
