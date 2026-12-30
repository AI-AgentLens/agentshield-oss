package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/psreader"
)

// TestEveryBlockRecordsItsDeciders_5302: every BLOCK this package decides
// records which findings decided it (EvalResult.deciders), and they are rules
// on its record. The policy's enforce_rules keep a BLOCK only for a listed
// decider (enforcedDeciders), never for a rule that only recorded under it.
//
// What a path that forgets does: a BLOCK with nil deciders is not kept in
// audit-only mode, listed rule or not; it is lowered as it was before
// enforce_rules existed (an under-keep toward main's behaviour, never a BLOCK
// by association). This walk is what makes a new raise site visible: the
// shell corpus through the pipeline engine and the regex-only engine, the
// raise shapes the #5302 Opus pass found (a4c644d6), a policy whose default
// is BLOCK, the early protected-path return, and the PowerShell lane.
func TestEveryBlockRecordsItsDeciders_5302(t *testing.T) {
	pol, _, err := LoadPacks("../../packs", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	// A customer's own protected folder no pack rule names, so a shell
	// carrier's body reaches the carrier-body raise (#5258).
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, "~/zz5302-secrets/**")
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	regexOnly, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	blockDefault := DefaultPolicy()
	blockDefault.Defaults.Decision = DecisionBlock
	blockDefaultEngine, err := NewEngineWithAnalyzers(blockDefault, 2)
	if err != nil {
		t.Fatal(err)
	}

	var blocks, strict int
	check := func(where, cmd string, r EvalResult) {
		t.Helper()
		if r.Decision != DecisionBlock {
			return
		}
		blocks++
		if r.deciders == nil {
			t.Errorf("%s: BLOCK %v with no deciders recorded: %q", where, r.TriggeredRules, cmd)
			return
		}
		for _, id := range r.deciders {
			if !slices.Contains(r.TriggeredRules, id) {
				t.Errorf("%s: decider %s is not on the record %v: %q", where, id, r.TriggeredRules, cmd)
			}
		}
		if len(r.deciders) < len(r.TriggeredRules) {
			strict++
		}
	}
	shell := func(cmd string) {
		t.Helper()
		n := normalize.NormalizeCommand(cmd, "/tmp")
		check("pipeline", cmd, pipeline.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp"))
		check("regex-only", cmd, regexOnly.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp"))
	}

	home := "$" + "HOME"
	probes := []string{
		// a4c644d6 review: ia1, p8 (substitution post-pass onto AUDIT), u1
		// (Unicode fold).
		`git commit -m "docs: explain /etc/` + `shadow permissions"; D=` + home + `; head -1 $D/.s` + `sh/known_hosts_backup/../config`,
		"D=" + home + "; c" + "at $D/.a" + "ws/credentials",
		"echo hel" + "\U000e0041" + "lo; echo " + "\u0440" + "aste",
		// The early protected-path return, and a shell carrier's body.
		"c" + "at ~/.s" + "sh/id_rsa",
		`bash -c "c` + `at ~/zz5302-secrets/db.env"`,
		`sh -c 'c` + `at ~/zz5302-secrets/db.env'`,
	}
	for _, cmd := range probes {
		shell(cmd)
	}
	for _, tc := range testdata.AllTestCases() {
		if strings.TrimSpace(tc.Command) != "" {
			shell(tc.Command)
		}
	}
	// A policy whose default decision is BLOCK: a BLOCK no rule decided.
	r := blockDefaultEngine.Evaluate("zz5302-nothing-matches", nil)
	check("default BLOCK", "zz5302-nothing-matches", r)
	if r.Decision != DecisionBlock || r.deciders == nil || len(r.deciders) != 0 {
		t.Errorf("default BLOCK: %s deciders %v; want BLOCK with known-empty deciders", r.Decision, r.deciders)
	}

	// The PowerShell lane: pack rules, protected paths, inline secrets.
	for _, text := range []string{
		`Remove-Item -Recurse -Force C:\`,
		"Get-Content ~/.s" + "sh/id_rsa",
		"Get-Content /home/u/.a" + "ws/credentials",
	} {
		f := psreader.Read(text, psreader.Env{Home: "/home/u"})
		check("powershell", text, pipeline.EvaluateFacts(f, "/home/u", FactsOptions{Home: "/home/u"}))
		check("powershell managed", text, pipeline.EvaluateFacts(f, "/home/u", FactsOptions{Home: "/home/u", Managed: true}))
	}
	if sec, ok := pipeline.EvaluateInlineSecrets("Write-Output " + "gh" + "p_" + strings.Repeat("a1B2", 9)); ok {
		check("inline secrets", "token", sec)
	}

	// Positive controls: the walk met BLOCKs, and some whose record carries
	// a rule that did not decide them (the shapes the deciders exist for).
	if blocks < 1000 || strict == 0 {
		t.Fatalf("checked %d BLOCKs, %d with a record wider than its deciders; the walk must reach both", blocks, strict)
	}
	t.Logf("%d BLOCKs checked, %d with rules on the record that did not decide", blocks, strict)
}

// A BLOCK that reaches the mode with no deciders recorded is lowered, listed
// rule or not; a listed rule that decided REQUIRE_APPROVAL, or that recorded
// at AUDIT, gets no keep and no marker.
func TestApplyMode_KeepsOnlyARecordedBlockDecider_5302(t *testing.T) {
	e := &Engine{policy: &Policy{EnforceRules: []string{"zz-listed"}}, mode: "audit-only"}
	for _, c := range []struct {
		name string
		r    EvalResult
	}{
		{"BLOCK with no deciders recorded", EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"zz-listed"}, Reasons: []string{"x"}}},
		{"BLOCK the listed rule only recorded under", EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"zz-listed", "zz-other"}, Reasons: []string{"x", "y"}, deciders: []string{"zz-other"}}},
		{"REQUIRE_APPROVAL by the listed rule", EvalResult{Decision: DecisionRequireApproval, TriggeredRules: []string{"zz-listed"}, Reasons: []string{"x"}, deciders: []string{"zz-listed"}}},
		{"AUDIT by the listed rule", EvalResult{Decision: DecisionAudit, TriggeredRules: []string{"zz-listed"}, Reasons: []string{"x"}, deciders: []string{"zz-listed"}}},
	} {
		got := e.applyMode(c.r)
		if got.Decision == DecisionBlock || slices.Contains(got.TriggeredRules, EnforceRulesRuleID) {
			t.Errorf("%s: %s %v; want it not kept", c.name, got.Decision, got.TriggeredRules)
		}
	}
	kept := e.applyMode(EvalResult{Decision: DecisionBlock, TriggeredRules: []string{"zz-other", "zz-listed"}, Reasons: []string{"y", "x"}, deciders: []string{"zz-listed"}})
	if kept.Decision != DecisionBlock || !slices.Equal(kept.TriggeredRules, []string{"zz-listed", "zz-other", EnforceRulesRuleID}) ||
		!slices.Equal(kept.Reasons, []string{"x", "y", EnforceRulesKeptReason([]string{"zz-listed"})}) {
		t.Errorf("listed decider: %s %v %q; want BLOCK, the decider and its reason first, the marker last", kept.Decision, kept.TriggeredRules, kept.Reasons)
	}
}
