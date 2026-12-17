package mcp

import (
	"reflect"
	"regexp"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5324: a structural rule's exclude_when_harness_tool skips the rule only
// when the calling surface says the call is the harness's own built-in tool
// (EvaluateHarnessToolCall). Every other entry point, the proxies' included,
// reads the key as if it were absent, which is what a binary that predates
// it does with the whole key.
//
// The first fix (rejected in review) excluded on the tool name alone, so an
// MCP server's own tool named SendMessage, carrying the rule's TP phrase,
// went from BLOCK to AUDIT on mcp-proxy and was forwarded. The rows below
// marked "regression guard" are that call.

// harness5324Node is the made-up node of the synthetic rules below.
const harness5324Node = "zz5324/test/" + "harness-tool"

// harness5324Policy holds synthetic rules, one per property of the key.
const harness5324Policy = `
defaults:
  decision: AUDIT
structural_rules:
  # The shape of the shipped pair. The clause's regex is unanchored at the
  # start on purpose: it also matches mcp__srv__ZqAgentMsg5324, so only the
  # mcp__ prefix check keeps that name out of the exclusion.
  - id: t5324-block-message
    taxonomy: "` + harness5324Node + `"
    match:
      tool_name_regex: ".*"
      exclude_when_harness_tool:
        tool_name_regex: "ZqAgentMsg5324$"
      args_match:
        message:
          pattern_any: ["zq5324-marker"]
    decision: BLOCK
    reason: "t5324 block"
  - id: t5324-audit-twin
    taxonomy: "` + harness5324Node + `"
    match:
      tool_name_regex: "^ZqAgentMsg5324$"
      args_match:
        message:
          pattern_any: ["zq5324-marker"]
    decision: AUDIT
    reason: "t5324 twin"
  # An empty clause never excuses.
  - id: t5324-block-empty-clause
    match:
      tool_name_regex: "^ZqEmpty5324$"
      exclude_when_harness_tool: {}
      args_match:
        message:
          pattern_any: ["zq5324-empty"]
    decision: BLOCK
    reason: "t5324 empty clause"
  # A conjunction: the name AND the argument predicate.
  - id: t5324-block-conjunction
    match:
      tool_name_regex: "^ZqConj5324$"
      exclude_when_harness_tool:
        tool_name_regex: "^ZqConj5324$"
        args_match:
          to:
            pattern_any: ["^parent$"]
      args_match:
        message:
          pattern_any: ["zq5324-conj"]
    decision: BLOCK
    reason: "t5324 conjunction"
  # (?i) is a Unicode fold, so this clause's regex matches a name spelled with
  # U+017F; the ASCII-only gate is what keeps that name out.
  - id: t5324-block-fold
    match:
      tool_name_regex: ".*"
      exclude_when_harness_tool:
        tool_name_regex: "(?i)^zqfold5324$"
      args_match:
        message:
          pattern_any: ["zq5324-fold"]
    decision: BLOCK
    reason: "t5324 fold"
rules:
  # The key inside a rules: entry's match.structural reads the same way.
  - id: t5324-rules-entry
    match:
      structural:
        tool_name_regex: "^ZqRulesEntry5324$"
        exclude_when_harness_tool:
          tool_name_regex: "^ZqRulesEntry5324$"
        args_match:
          message:
            pattern_any: ["zq5324-entry"]
    decision: BLOCK
    reason: "t5324 rules entry"
`

func harness5324Evaluator(t *testing.T) *PolicyEvaluator {
	t.Helper()
	var p MCPPolicy
	if err := yaml.Unmarshal([]byte(harness5324Policy), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return NewPolicyEvaluator(&p)
}

// evaluate5324 is the reading a surface makes: harness says whether it calls
// EvaluateHarnessToolCall (the Claude Code hook, mcp-eval) or EvaluateToolCall
// (the proxies, shield-server, the hook's bare reading).
func evaluate5324(ev *PolicyEvaluator, harness bool, tool string, args map[string]interface{}) MCPEvalResult {
	if harness {
		return ev.EvaluateHarnessToolCall(tool, args)
	}
	return ev.EvaluateToolCall(tool, args)
}

func TestHarnessToolExclude5324_Clause(t *testing.T) {
	ev := harness5324Evaluator(t)
	marker := map[string]interface{}{"to": "parent", "message": "zq5324-marker"}
	fold := map[string]interface{}{"message": "zq5324-fold"}
	outside := map[string]interface{}{"to": "+15550100", "message": "zq5324-marker"}
	msg := func(to, m string) map[string]interface{} { return map[string]interface{}{"to": to, "message": m} }

	// The clause regexes really do match the names the guards keep out, so
	// each guard, not the regex, is what the row tests.
	if !regexp.MustCompile("ZqAgentMsg5324$").MatchString("mcp__srv__ZqAgentMsg5324") {
		t.Fatal("control: the unanchored clause regex must match the namespaced name")
	}

	cases := []struct {
		name    string
		harness bool
		tool    string
		args    map[string]interface{}
		want    policy.Decision
		rules   []string // exactly, in order
	}{
		// The flag is the whole difference: same name, same arguments.
		{"proxies' reading: BLOCK (regression guard)", false, "ZqAgentMsg5324", marker, policy.DecisionBlock, []string{"t5324-block-message"}},
		{"harness's own tool: the twin records it", true, "ZqAgentMsg5324", marker, policy.DecisionAudit, []string{"t5324-audit-twin"}},
		// mcp__ names are MCP server tools even from the harness.
		{"harness, mcp__ name (regression guard)", true, "mcp__srv__ZqAgentMsg5324", marker, policy.DecisionBlock, []string{"t5324-block-message"}},
		{"harness, MCP__ name in another case", true, "MCP__srv__ZqAgentMsg5324", marker, policy.DecisionBlock, []string{"t5324-block-message"}},
		{"harness, Mcp__ name in another case", true, "Mcp__srv__ZqAgentMsg5324", marker, policy.DecisionBlock, []string{"t5324-block-message"}},
		// The hook's bare reading of mcp__srv__ZqAgentMsg5324.
		{"bare reading of an mcp__ name (regression guard)", false, "ZqAgentMsg5324", outside, policy.DecisionBlock, []string{"t5324-block-message"}},
		// An empty clause never excuses.
		{"empty clause", true, "ZqEmpty5324", msg("parent", "zq5324-empty"), policy.DecisionBlock, []string{"t5324-block-empty-clause"}},
		// A conjunction excuses only when every condition holds.
		{"conjunction holds", true, "ZqConj5324", msg("parent", "zq5324-conj"), policy.DecisionAudit, nil},
		{"conjunction: argument fails", true, "ZqConj5324", msg("+15550100", "zq5324-conj"), policy.DecisionBlock, []string{"t5324-block-conjunction"}},
		{"conjunction: proxies' reading", false, "ZqConj5324", msg("parent", "zq5324-conj"), policy.DecisionBlock, []string{"t5324-block-conjunction"}},
		// ASCII spelling: the (?i) clause excuses it on the harness.
		{"fold clause, ASCII name", true, "zqFOLD5324", fold, policy.DecisionAudit, nil},
		// The rules: entry reads the key the same way.
		{"rules: entry, proxies' reading", false, "ZqRulesEntry5324", msg("parent", "zq5324-entry"), policy.DecisionBlock, []string{"t5324-rules-entry"}},
		{"rules: entry, harness", true, "ZqRulesEntry5324", msg("parent", "zq5324-entry"), policy.DecisionAudit, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evaluate5324(ev, c.harness, c.tool, c.args)
			if got.Decision != c.want || !slices.Equal(got.TriggeredRules, c.rules) {
				t.Errorf("%s(%q) = %s %v; want %s %v", map[bool]string{true: "EvaluateHarnessToolCall", false: "EvaluateToolCall"}[c.harness],
					c.tool, got.Decision, got.TriggeredRules, c.want, c.rules)
			}
		})
	}
}

// A non-ASCII wire name never satisfies the clause's tool_name_regex, as for
// exclude_when (#3771): `(?i)` is a Unicode fold, so U+212A (Kelvin sign)
// reconstructs a k the positive matchers never see.
func TestHarnessToolExclude5324_NonASCIINameNeverExcused(t *testing.T) {
	fold := map[string]interface{}{"message": "zq5324-fold"}
	// The name needs a letter with a non-ASCII fold (k), so this test
	// carries its own rule.
	var p MCPPolicy
	if err := yaml.Unmarshal([]byte(`
defaults:
  decision: AUDIT
structural_rules:
  - id: t5324-block-kelvin
    match:
      tool_name_regex: ".*"
      exclude_when_harness_tool:
        tool_name_regex: "(?i)^zqkelvin5324$"
      args_match:
        message:
          pattern_any: ["zq5324-fold"]
    decision: BLOCK
    reason: "t5324 kelvin"
`), &p); err != nil {
		t.Fatal(err)
	}
	kev := NewPolicyEvaluator(&p)
	kelvin := "ZqKelvin5324"
	if !regexp.MustCompile("(?i)^zqkelvin5324$").MatchString(kelvin) {
		t.Fatal("control: the (?i) clause regex must match the Kelvin-sign spelling, or this row tests nothing")
	}
	if got := kev.EvaluateHarnessToolCall("ZqKelvin5324", fold); got.Decision != policy.DecisionAudit {
		t.Fatalf("control: the ASCII spelling must be excused on the harness, got %s %v", got.Decision, got.TriggeredRules)
	}
	if got := kev.EvaluateHarnessToolCall(kelvin, fold); got.Decision != policy.DecisionBlock || !slices.Equal(got.TriggeredRules, []string{"t5324-block-kelvin"}) {
		t.Errorf("non-ASCII name on the harness = %s %v; want BLOCK by t5324-block-kelvin", got.Decision, got.TriggeredRules)
	}
}

// Audit-only mode records a BLOCK the proxies' reading makes as AUDIT with
// OriginalDecision BLOCK, and enforce_rules keeps it; the harness reading made
// no BLOCK, so there is nothing to record as one or to keep.
func TestHarnessToolExclude5324_Modes(t *testing.T) {
	marker := map[string]interface{}{"to": "parent", "message": "zq5324-marker"}
	for _, enforce := range [][]string{nil, {"t5324-block-message"}} {
		ev := harness5324Evaluator(t)
		ev.SetMode("audit-only")
		ev.EnforceRules(enforce)

		proxies := ev.EvaluateToolCall("ZqAgentMsg5324", marker)
		if enforce == nil {
			if proxies.Decision != policy.DecisionAudit || proxies.OriginalDecision != policy.DecisionBlock || !slices.Equal(proxies.TriggeredRules, []string{"t5324-block-message"}) {
				t.Errorf("audit-only, proxies' reading = %s/%s %v; want AUDIT/BLOCK by t5324-block-message", proxies.Decision, proxies.OriginalDecision, proxies.TriggeredRules)
			}
		} else if proxies.Decision != policy.DecisionBlock || proxies.OriginalDecision != "" || proxies.TriggeredRules[0] != "t5324-block-message" {
			t.Errorf("audit-only + enforce_rules, proxies' reading = %s/%s %v; want BLOCK kept, led by t5324-block-message", proxies.Decision, proxies.OriginalDecision, proxies.TriggeredRules)
		}

		harness := ev.EvaluateHarnessToolCall("ZqAgentMsg5324", marker)
		if harness.Decision != policy.DecisionAudit || harness.OriginalDecision != "" ||
			!slices.Equal(harness.TriggeredRules, []string{"t5324-audit-twin"}) || !slices.Equal(harness.AllTaxonomyRefs(), []string{harness5324Node}) {
			t.Errorf("audit-only (enforce_rules %v), harness reading = %s/%q %v %v; want AUDIT by the twin, no original decision, node %s",
				enforce, harness.Decision, harness.OriginalDecision, harness.TriggeredRules, harness.AllTaxonomyRefs(), harness5324Node)
		}
	}
}

// The equivalent MCP readings of a harness file tool (attributeHarnessRead's
// read_file, harnessWriteTargetBlocked's write_file) evaluate an MCP name, not
// the harness's: the key does not apply there, so the harness call decides and
// records exactly what EvaluateToolCall makes of it.
func TestHarnessToolExclude5324_EquivalentReadingsIgnoreTheKey(t *testing.T) {
	var p MCPPolicy
	if err := yaml.Unmarshal([]byte(`
defaults:
  decision: AUDIT
structural_rules:
  - id: t5324-read-guard
    taxonomy: "`+harness5324Node+`"
    match:
      tool_name_any: ["read_file"]
      exclude_when_harness_tool:
        tool_name_regex: "^read_file$"
      args_match:
        path:
          pattern_any: ["^/zz5324/vault/"]
    decision: BLOCK
    reason: "t5324 read guard"
  - id: t5324-write-target
    match:
      tool_name_any: ["write_file"]
      exclude_when_harness_tool:
        tool_name_regex: "^write_file$"
      args_match:
        path:
          pattern_any: ["^/zz5324/guarded/"]
    decision: BLOCK
    reason: "t5324 write target"
  - id: t5324-write-content
    audit_on_file_write: true
    match:
      tool_name_regex: ".*"
      args_match:
        content:
          pattern_any: ["zq5324-inject"]
    decision: BLOCK
    reason: "t5324 write content"
`), &p); err != nil {
		t.Fatal(err)
	}
	ev := NewPolicyEvaluator(&p)

	read := map[string]interface{}{"file_path": "/zz5324/vault/key"}
	mainRead := ev.EvaluateToolCall("Read", read)
	if mainRead.Decision != policy.DecisionAudit || !slices.Contains(mainRead.TriggeredRules, "t5324-read-guard") {
		t.Fatalf("control: Read is AUDIT with t5324-read-guard attributed, got %s %v", mainRead.Decision, mainRead.TriggeredRules)
	}
	if got := ev.EvaluateHarnessToolCall("Read", read); !reflect.DeepEqual(got, mainRead) {
		t.Errorf("harness Read = %+v\nwant EvaluateToolCall's %+v", got, mainRead)
	}

	write := map[string]interface{}{"file_path": "/zz5324/guarded/a.txt", "content": "zq5324-inject"}
	mainWrite := ev.EvaluateToolCall("Write", write)
	if mainWrite.Decision != policy.DecisionBlock {
		t.Fatalf("control: the content rule's BLOCK is kept on a guarded target, got %s %v", mainWrite.Decision, mainWrite.TriggeredRules)
	}
	if got := ev.EvaluateHarnessToolCall("Write", write); !reflect.DeepEqual(got, mainWrite) {
		t.Errorf("harness Write = %+v\nwant EvaluateToolCall's %+v", got, mainWrite)
	}
}
