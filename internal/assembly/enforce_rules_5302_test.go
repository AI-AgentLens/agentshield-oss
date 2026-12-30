package assembly

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/psreader"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
	"gopkg.in/yaml.v3"
)

// #5302: the policy's enforce_rules keep a BLOCK a listed rule decided in
// audit-only mode, through the engines every surface builds here: the shell
// engine (POSIX pipeline, regex fallback's twin, the PowerShell lane's
// EvaluateFacts and inline-secrets reading) and the tool-call evaluator, the
// way the hook's tool path, mcp-eval and shield-server apply the mode
// (ApplyModeKeepingSelfProtection). Every rule is test-local (zz5302-*); the
// Go-built families are protected-path and guardian-secrets_in_command.

const (
	er5302BlockA = "zz5302-block-a" // BLOCK on `zz5302a ...`
	er5302BlockB = "zz5302-block-b" // BLOCK on `zz5302b ...`
	er5302AuditB = "zz5302-audit-b" // AUDIT on anything naming zz5302b
	er5302Held   = "/tmp/zz5302-held/**"
)

func er5302ShellPolicy(list []string) *policy.Policy {
	pol := policy.DefaultPolicy()
	pol.Defaults.Decision = policy.DecisionAudit
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, er5302Held)
	pol.Rules = append(pol.Rules,
		policy.Rule{ID: er5302BlockA, Match: policy.Match{CommandRegex: `^zz5302a\b`}, Decision: policy.DecisionBlock, Reason: "zz5302: a"},
		policy.Rule{ID: er5302BlockB, Match: policy.Match{CommandRegex: `^zz5302b\b`}, Decision: policy.DecisionBlock, Reason: "zz5302: b"},
		policy.Rule{ID: er5302AuditB, Match: policy.Match{CommandRegex: `zz5302b`}, Decision: policy.DecisionAudit, Reason: "zz5302: b is recorded"},
	)
	pol.EnforceRules = list
	return pol
}

func er5302Engine(t *testing.T, mode string, list []string) *policy.Engine {
	t.Helper()
	e, err := ShellEngine(er5302ShellPolicy(list), 2, mode)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func er5302Eval(e *policy.Engine, cmd string) policy.EvalResult {
	n := normalize.NormalizeCommand(cmd, "/tmp")
	return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp")
}

// er5302Kept reports whether r is a BLOCK the list kept for ids: BLOCK, no
// original decision, the rules that fired first, then the enforce_rules
// marker with the line naming exactly ids.
func er5302Kept(r policy.EvalResult, ids ...string) bool {
	n, m := len(r.TriggeredRules), len(r.Reasons)
	return r.Decision == policy.DecisionBlock && r.OriginalDecision == "" &&
		n > 1 && r.TriggeredRules[n-1] == policy.EnforceRulesRuleID && r.TriggeredRules[0] != policy.EnforceRulesRuleID &&
		m > 1 && r.Reasons[m-1] == policy.EnforceRulesKeptReason(ids)
}

// er5302Unmarked is a kept record without its marker: what enforce mode
// records for the same command.
func er5302Unmarked(rules []string) []string { return rules[:len(rules)-1] }

func er5302Lowered(r policy.EvalResult) bool {
	return r.Decision == policy.DecisionAudit && r.OriginalDecision == policy.DecisionBlock
}

func er5302Token() string { return "gh" + "p_" + strings.Repeat("a1B2", 9) }

// The shell engine, one row per family and per shape of contract item 1.
func TestShellEngine_EnforceRules_5302(t *testing.T) {
	clearCIEnv(t)
	testhome.Set(t, t.TempDir())
	held := "cat /tmp/zz5302-held/x"
	secret := "echo " + er5302Token()
	for _, tc := range []struct {
		name    string
		list    []string
		cmd     string
		kept    []string // nil: lowered to AUDIT with original BLOCK
		has     []string // rules the kept record also names, after the lead
		beneath []string // rules after the marker (#5329)
	}{
		{"pack rule listed", []string{er5302BlockA}, "zz5302a now", []string{er5302BlockA}, []string{er5302BlockA}, nil},
		{"another rule's BLOCK is lowered", []string{er5302BlockA}, "zz5302b now", nil, nil, nil},
		// Not kept by association: the listed AUDIT rule recorded on the
		// same command, beside the unlisted rule's BLOCK.
		{"a listed AUDIT rule beside an unlisted BLOCK", []string{er5302AuditB}, "zz5302b now", nil, nil, nil},
		{"a listed BLOCK beside an unlisted BLOCK", []string{er5302BlockA}, "zz5302a now; zz5302b now", []string{er5302BlockA}, []string{er5302BlockA, er5302BlockB}, nil},
		// Go-built: protected-path is decided before the pipeline runs.
		{"protected-path listed", []string{policy.ProtectedPathRuleID}, held, []string{policy.ProtectedPathRuleID}, []string{policy.ProtectedPathRuleID}, nil},
		{"protected-path unlisted", []string{er5302BlockA}, held, nil, nil, nil},
		// The protected-path BLOCK returns before the pipeline, which would
		// have found the listed rule: the rest of the evaluation is asked,
		// and the listed rule follows the marker (#5329).
		{"protected-path masks a listed rule", []string{er5302BlockA}, held + "; zz5302a now", []string{er5302BlockA}, []string{policy.ProtectedPathRuleID}, []string{er5302BlockA}},
		// Go-built: a guardian heuristic.
		{"guardian finding listed", []string{"guardian-secrets_in_command"}, secret, []string{"guardian-secrets_in_command"}, []string{"guardian-secrets_in_command"}, nil},
		{"guardian finding unlisted", []string{er5302BlockA}, secret, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enf := er5302Eval(er5302Engine(t, "enforce", nil), tc.cmd)
			if enf.Decision != policy.DecisionBlock {
				t.Fatalf("setup: enforce mode decides %s %v; want BLOCK", enf.Decision, enf.TriggeredRules)
			}
			if r := er5302Eval(er5302Engine(t, "audit-only", nil), tc.cmd); !er5302Lowered(r) {
				t.Fatalf("setup: audit-only without a list decides %s (original %q) %v; want AUDIT with original BLOCK", r.Decision, r.OriginalDecision, r.TriggeredRules)
			}
			// r is the record before the rules beneath a protected-path BLOCK
			// are appended (#5329); the checks below read it, and the rules
			// appended after it are checked last.
			r, full := rb5329Eval(er5302Engine(t, "audit-only", tc.list), tc.cmd, "/tmp")
			if tail, ok := rb5329Tail(r, full); !ok || !slices.Equal(tail, tc.beneath) {
				t.Errorf("list %v: record %v; want %v, then %v", tc.list, full.TriggeredRules, r.TriggeredRules, tc.beneath)
			}
			if tc.kept == nil {
				if !er5302Lowered(r) || slices.Contains(r.TriggeredRules, policy.EnforceRulesRuleID) {
					t.Errorf("list %v: %s (original %q) %v; want AUDIT with original BLOCK, no enforce_rules lead", tc.list, r.Decision, r.OriginalDecision, r.TriggeredRules)
				}
				return
			}
			if !er5302Kept(r, tc.kept...) {
				t.Errorf("list %v: %s (original %q) %v %q; want BLOCK kept for %v", tc.list, r.Decision, r.OriginalDecision, r.TriggeredRules, r.Reasons, tc.kept)
			}
			for _, id := range tc.has {
				if !slices.Contains(er5302Unmarked(r.TriggeredRules), id) {
					t.Errorf("list %v: record %v does not name %s", tc.list, r.TriggeredRules, id)
				}
			}
			// The rule that decided leads the record, and the record without
			// the marker is enforce mode's: rules, reasons and taxonomy.
			if r.TriggeredRules[0] != tc.has[0] {
				t.Errorf("kept record %v; want %s first", r.TriggeredRules, tc.has[0])
			}
			if !slices.Equal(er5302Unmarked(r.TriggeredRules), enf.TriggeredRules) || !slices.Equal(er5302Unmarked(r.Reasons), enf.Reasons) || !slices.Equal(r.TaxonomyRefs, enf.TaxonomyRefs) {
				t.Errorf("kept record %v %q %v; enforce mode's is %v %q %v", r.TriggeredRules, r.Reasons, r.TaxonomyRefs, enf.TriggeredRules, enf.Reasons, enf.TaxonomyRefs)
			}
		})
	}
}

// Enforce mode reads nothing from the list: every command decides and
// records exactly as with no list.
func TestShellEngine_EnforceRules_EnforceModeIgnoresTheList_5302(t *testing.T) {
	clearCIEnv(t)
	testhome.Set(t, t.TempDir())
	list := []string{er5302BlockA, er5302AuditB, policy.ProtectedPathRuleID, "guardian-secrets_in_command"}
	for _, cmd := range []string{"zz5302a now", "zz5302b now", "zz5302a now; zz5302b now", "cat /tmp/zz5302-held/x; zz5302a now", "echo " + er5302Token(), "ls"} {
		want := er5302Eval(er5302Engine(t, "enforce", nil), cmd)
		got := er5302Eval(er5302Engine(t, "enforce", list), cmd)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: with the list %+v\n  without %+v", cmd, got, want)
		}
	}
}

// The PowerShell lane: EvaluateFacts' protected-path BLOCK and the
// inline-secrets reading both apply the list.
func TestPowerShellLane_EnforceRules_5302(t *testing.T) {
	lane := func(list []string) *PowerShellLane {
		return &PowerShellLane{Engine: er5302Engine(t, "audit-only", list), Env: psreader.Env{Home: "/home/u"}, Opts: policy.FactsOptions{Home: "/home/u"},
			Cwd: "/home/u", MaxDepth: 2,
			POSIX: func(string) policy.EvalResult { return policy.EvalResult{Decision: policy.DecisionAudit} }}
	}
	for _, tc := range []struct {
		text string
		id   string
	}{
		{"Get-Content /tmp/zz5302-held/x", policy.ProtectedPathRuleID},
		{"Write-Output " + er5302Token(), "guardian-secrets_in_command"},
	} {
		r, err := lane([]string{tc.id}).Read(tc.text)
		if err != nil || !er5302Kept(r, tc.id) {
			t.Errorf("%q, %s listed: %s (original %q) %v %q (err %v); want BLOCK kept for it", tc.text, tc.id, r.Decision, r.OriginalDecision, r.TriggeredRules, r.Reasons, err)
		}
		r, err = lane([]string{er5302BlockA}).Read(tc.text)
		if err != nil || !er5302Lowered(r) {
			t.Errorf("%q, %s unlisted: %s (original %q) %v (err %v); want AUDIT with original BLOCK", tc.text, tc.id, r.Decision, r.OriginalDecision, r.TriggeredRules, err)
		}
	}
}

const er5302MCPPolicy = `defaults:
  decision: AUDIT
rules:
  - id: zz5302-mcp-block
    taxonomy: "zz5302/test/held-target"
    match:
      tool_name: zz5302_probe
      argument_patterns:
        target: "held-*"
    decision: BLOCK
    reason: "zz5302: a held target"
  - id: zz5302-mcp-audit
    match:
      tool_name: zz5302_probe
    decision: AUDIT
    reason: "zz5302: every probe is recorded"
  - id: zz5302-mcp-wire
    match:
      tool_name: mcp__zz__zz5302_probe
    decision: BLOCK
    reason: "zz5302: the wire name"
value_limits:
  - id: zz5302-cap
    tool_pattern: zz5302_probe
    argument: units
    max: 10
    decision: BLOCK
    reason: "zz5302: units over the cap"
`

func er5302MCP(t *testing.T, list []string) *mcp.PolicyEvaluator {
	t.Helper()
	var p mcp.MCPPolicy
	if err := yaml.Unmarshal([]byte(er5302MCPPolicy), &p); err != nil {
		t.Fatal(err)
	}
	return MCPEvaluator(&p, policy.ToolCallInputs{ProtectedPaths: []string{er5302Held}, EnforceRules: list}, "")
}

// er5302ToolVerdict is a tool call's verdict as shield-server computes it:
// the wire name and the bare name (#4351), value_limits, then the mode.
func er5302ToolVerdict(ev *mcp.PolicyEvaluator, mode, tool string, args map[string]interface{}) mcp.MCPEvalResult {
	r := ev.EvaluateToolCall(tool, args)
	if bare, ok := mcp.BareToolName(tool); ok {
		r = mcp.PreferBlockingBareResult(r, ev.EvaluateToolCall(bare, args))
	}
	r, _ = ev.ApplyValueLimits(r, tool, args)
	return ev.ApplyModeKeepingSelfProtection(r, mode, tool, args)
}

func er5302ToolKept(r mcp.MCPEvalResult, ids ...string) bool {
	n, m := len(r.TriggeredRules), len(r.Reasons)
	return r.Decision == policy.DecisionBlock && r.OriginalDecision == "" &&
		n > 1 && r.TriggeredRules[n-1] == policy.EnforceRulesRuleID && r.TriggeredRules[0] != policy.EnforceRulesRuleID &&
		m > 1 && r.Reasons[m-1] == policy.EnforceRulesKeptReason(ids)
}

// The tool-call evaluator, one row per family and per shape of contract
// item 1, including the two places a BLOCK's record carries rules that did
// not decide it (value_limits) or drops a reading that also BLOCKed (the
// bare-name tie).
func TestMCPEvaluator_EnforceRules_5302(t *testing.T) {
	testhome.Set(t, t.TempDir())
	held := map[string]interface{}{"target": "held-1"}
	over := map[string]interface{}{"target": "free", "units": 50}
	read := map[string]interface{}{"path": "/tmp/zz5302-held/x"}
	for _, tc := range []struct {
		name string
		list []string
		tool string
		args map[string]interface{}
		kept []string // nil: lowered
	}{
		{"MCP rule listed", []string{"zz5302-mcp-block"}, "zz5302_probe", held, []string{"zz5302-mcp-block"}},
		{"MCP rule unlisted", []string{"zz5302-cap"}, "zz5302_probe", held, nil},
		{"a listed AUDIT rule beside an unlisted rule's BLOCK", []string{"zz5302-mcp-audit"}, "zz5302_probe", held, nil},
		{"value limit rule listed", []string{"zz5302-cap"}, "zz5302_probe", over, []string{"zz5302-cap"}},
		// The value_limits record keeps the rule matcher's AUDIT rule in
		// front of its own BLOCK: that rule did not decide it.
		{"a listed AUDIT rule beside a value-limit BLOCK", []string{"zz5302-mcp-audit"}, "zz5302_probe", over, nil},
		// Go-built: the customer's protected path on a tool call (#4645).
		{"protected-path listed", []string{policy.ProtectedPathRuleID}, "read_file", read, []string{policy.ProtectedPathRuleID}},
		{"protected-path unlisted", []string{"zz5302-mcp-block"}, "read_file", read, nil},
		// The bare-name tie: the wire name's BLOCK (unlisted) keeps its
		// record, and the bare name's BLOCK by the listed rule still counts,
		// and leads the kept record (#5349).
		{"listed rule BLOCKs only the dropped bare reading", []string{"zz5302-mcp-block"}, "mcp__zz__zz5302_probe", held, []string{"zz5302-mcp-block"}},
		{"bare-name tie, nothing listed decides", []string{"zz5302-cap"}, "mcp__zz__zz5302_probe", held, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enf := er5302ToolVerdict(er5302MCP(t, nil), "enforce", tc.tool, tc.args)
			if enf.Decision != policy.DecisionBlock {
				t.Fatalf("setup: enforce mode decides %s %v; want BLOCK", enf.Decision, enf.TriggeredRules)
			}
			if r := er5302ToolVerdict(er5302MCP(t, nil), "audit-only", tc.tool, tc.args); r.Decision != policy.DecisionAudit || r.OriginalDecision != policy.DecisionBlock {
				t.Fatalf("setup: audit-only without a list: %s (original %q)", r.Decision, r.OriginalDecision)
			}
			// Enforce mode with the list is enforce mode without it.
			if got := er5302ToolVerdict(er5302MCP(t, tc.list), "enforce", tc.tool, tc.args); !reflect.DeepEqual(got, enf) {
				t.Errorf("enforce mode with the list %+v\n  without %+v", got, enf)
			}
			r := er5302ToolVerdict(er5302MCP(t, tc.list), "audit-only", tc.tool, tc.args)
			if tc.kept == nil {
				if r.Decision != policy.DecisionAudit || r.OriginalDecision != policy.DecisionBlock || slices.Contains(r.TriggeredRules, policy.EnforceRulesRuleID) {
					t.Errorf("list %v: %s (original %q) %v; want AUDIT with original BLOCK", tc.list, r.Decision, r.OriginalDecision, r.TriggeredRules)
				}
				return
			}
			if !er5302ToolKept(r, tc.kept...) {
				t.Errorf("list %v: %s (original %q) %v %q; want BLOCK kept for %v", tc.list, r.Decision, r.OriginalDecision, r.TriggeredRules, r.Reasons, tc.kept)
			}
			// The first rule is one that decided: the listed rule; the
			// value-limit label, which enforce mode puts before the value
			// limit's own rule. Enforce mode's record leads the value-limit
			// BLOCK with the matcher's AUDIT rule, which did not decide it;
			// the kept record moves that rule behind. On the bare-name tie
			// the wire reading's record is kept, and the listed rule that
			// decided only the dropped bare reading leads it, with its reason
			// and its node first (#5349). Without the marker and that lead,
			// it holds the same rules and reasons as enforce mode's, and the
			// same taxonomy.
			first := tc.kept[0]
			if tc.kept[0] == "zz5302-cap" {
				first = "value-limit"
			}
			if r.TriggeredRules[0] != first {
				t.Errorf("kept record %v; want %s first", r.TriggeredRules, first)
			}
			rules, reasons, refs := r.TriggeredRules, r.Reasons, r.AllTaxonomyRefs()
			if strings.HasPrefix(tc.tool, "mcp__") && !slices.Contains(enf.TriggeredRules, tc.kept[0]) {
				if len(refs) == 0 || refs[0] != "zz5302/test/held-target" {
					t.Errorf("kept taxonomy %v; want the listed rule's node first", refs)
				}
				rules, reasons, refs = rules[1:], reasons[1:], refs[1:]
			}
			sorted := func(xs []string) []string { xs = slices.Clone(xs); slices.Sort(xs); return xs }
			if !slices.Equal(sorted(er5302Unmarked(rules)), sorted(enf.TriggeredRules)) || !slices.Equal(sorted(er5302Unmarked(reasons)), sorted(enf.Reasons)) || !slices.Equal(refs, enf.AllTaxonomyRefs()) {
				t.Errorf("kept record %v %q %v; enforce mode's is %v %q %v", r.TriggeredRules, r.Reasons, r.AllTaxonomyRefs(), enf.TriggeredRules, enf.Reasons, enf.AllTaxonomyRefs())
			}
		})
	}
}
