package mcp

import (
	"fmt"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5360: the read rules name read_file, and the reference filesystem server
// now reads with read_text_file, read_media_file (both `path`) and
// read_multiple_files (`paths`, a list). The same read sent by those tools
// met no rule. The fix is one more raise-only reading (toolAliasReadings).
// Probe paths are assembled from pieces: this machine's own hook reads test
// sources.

type ta5360Args = map[string]interface{}

func ta5360Key() string  { return "/home/user/.ssh/" + "id_rsa" }
func ta5360Note() string { return "/home/user/notes/todo.md" }

// ta5360Evaluator is a small policy: one BLOCK and one AUDIT read rule
// written for read_file, a BLOCK that fires for every tool except read_file,
// and a BLOCK with an exclusion.
func ta5360Evaluator(mode string, enforce ...string) *PolicyEvaluator {
	e := NewPolicyEvaluator(&MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{
			{ID: "t-block-key", Decision: policy.DecisionBlock, Reason: "key read",
				Match: MCPMatch{ToolNameAny: []string{"read_file", "cat_file"}, ArgumentPatterns: map[string]string{"path": "**/.ssh/id_*"}}},
			{ID: "t-audit-notes", Decision: policy.DecisionAudit, Reason: "notes read",
				Match: MCPMatch{ToolNameAny: []string{"read_file"}, ArgumentPatterns: map[string]string{"path": "**/notes/**"}}},
			{ID: "t-block-other-readers", Decision: policy.DecisionBlock, Reason: "store opened by a tool other than read_file",
				Match: MCPMatch{ToolNameNotPrefixAny: []string{"read_file"}, ArgumentPatterns: map[string]string{"path": "/srv/store/**"}}},
			{ID: "t-block-etc", Decision: policy.DecisionBlock, Reason: "system file read",
				Match: MCPMatch{ToolNameAny: []string{"read_file"}, ArgumentPatterns: map[string]string{"path": "/etc/**"},
					ExcludeArgumentPatterns: map[string][]string{"path": {"/etc/hosts"}}}},
		},
	})
	if mode != "" {
		e.SetMode(mode)
	}
	if len(enforce) > 0 {
		e.EnforceRules(enforce)
	}
	return e
}

// TestToolAliasReadings_Table is the table for the reading itself.
func TestToolAliasReadings_Table(t *testing.T) {
	many := make([]interface{}, 0, maxToolAliasPathReadings+3)
	for i := 0; i < maxToolAliasPathReadings+3; i++ {
		many = append(many, fmt.Sprintf("/w/%d", i))
	}
	manyWant := []ta5360Args{{"paths": many}}
	for i := 0; i < maxToolAliasPathReadings; i++ {
		manyWant = append(manyWant, ta5360Args{"path": many[i]})
	}
	manyWant = append(manyWant, ta5360Args{"path": many[maxToolAliasPathReadings:]})

	cases := []struct {
		name, tool string
		in         ta5360Args
		alias      string
		want       []ta5360Args
	}{
		{"read_text_file", "read_text_file", ta5360Args{"path": "/w/a", "head": 5.0}, "read_file", []ta5360Args{{"path": "/w/a", "head": 5.0}}},
		{"read_media_file", "read_media_file", ta5360Args{"path": "/w/a"}, "read_file", []ta5360Args{{"path": "/w/a"}}},
		{"hyphens", "read-text-file", ta5360Args{"path": "/w/a"}, "read_file", []ta5360Args{{"path": "/w/a"}}},
		{"capitals", "READ_TEXT_FILE", ta5360Args{"path": "/w/a"}, "read_file", []ta5360Args{{"path": "/w/a"}}},
		{"confusable letter", "reаd_text_file", ta5360Args{"path": "/w/a"}, "read_file", []ta5360Args{{"path": "/w/a"}}},
		{"read_multiple_files: as written, then one reading per item", "read_multiple_files", ta5360Args{"paths": []interface{}{"/w/a", "/w/b"}, "n": 1.0}, "read_file",
			[]ta5360Args{{"paths": []interface{}{"/w/a", "/w/b"}, "n": 1.0}, {"path": "/w/a", "n": 1.0}, {"path": "/w/b", "n": 1.0}}},
		{"read_multiple_files: a repeated item is read once", "read_multiple_files", ta5360Args{"paths": []interface{}{"/w/a", "/w/a"}}, "read_file",
			[]ta5360Args{{"paths": []interface{}{"/w/a", "/w/a"}}, {"path": "/w/a"}}},
		{"read_multiple_files: the list named loosely", "read_multiple_files", ta5360Args{"Paths": []interface{}{"/w/a"}}, "read_file",
			[]ta5360Args{{"Paths": []interface{}{"/w/a"}}, {"path": "/w/a"}}},
		{"read_multiple_files: past the bound the rest is one list", "read_multiple_files", ta5360Args{"paths": many}, "read_file", manyWant},
		{"read_multiple_files: empty list", "read_multiple_files", ta5360Args{"paths": []interface{}{}}, "read_file", []ta5360Args{{"paths": []interface{}{}}}},
		{"read_multiple_files: no list", "read_multiple_files", ta5360Args{"path": "/w/a"}, "read_file", []ta5360Args{{"path": "/w/a"}}},
		{"read_multiple_files: paths is a string", "read_multiple_files", ta5360Args{"paths": "/w/a"}, "read_file", []ta5360Args{{"paths": "/w/a"}}},
		{"read_multiple_files: nil arguments", "read_multiple_files", nil, "read_file", []ta5360Args{nil}},

		{"not an alias: read_file itself", "read_file", ta5360Args{"path": "/w/a"}, "", nil},
		{"not an alias: write_file", "write_file", ta5360Args{"path": "/w/a"}, "", nil},
		{"not an alias: a longer name", "read_text_file_v2", ta5360Args{"path": "/w/a"}, "", nil},
		{"not an alias: the wire name with its server prefix", "mcp__filesystem__read_text_file", ta5360Args{"path": "/w/a"}, "", nil},
		{"not an alias: another tool with a paths list", "search_files", ta5360Args{"paths": []interface{}{"/w/a"}}, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := fmt.Sprint(tc.in)
			alias, got := toolAliasReadings(tc.tool, tc.in)
			if fmt.Sprint(tc.in) != before {
				t.Fatalf("input mutated: %v", tc.in)
			}
			if alias != tc.alias {
				t.Fatalf("alias %q, want %q", alias, tc.alias)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("readings\n  got  %v\n  want %v", got, tc.want)
			}
		})
	}
}

// A read rule written for read_file decides the same read sent by the
// reference server's tools, and the record names the rule.
func TestToolAliasReading_ReadRulesDecideTheAliasedTools(t *testing.T) {
	e := ta5360Evaluator("")
	for _, row := range []struct {
		name, tool string
		args       ta5360Args
		want       policy.Decision
		rules      []string
	}{
		{"read_file, as before", "read_file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read_text_file", "read_text_file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read_media_file", "read_media_file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read-text-file", "read-text-file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read_text_file, the path under file_path", "read_text_file", ta5360Args{"file_path": ta5360Key()}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read_text_file, folder in capitals", "read_text_file", ta5360Args{"path": "/home/user/.SSH/" + "id_rsa"}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read_multiple_files, the key alone", "read_multiple_files", ta5360Args{"paths": []interface{}{ta5360Key()}}, policy.DecisionBlock, []string{"t-block-key"}},
		{"read_multiple_files, the key last", "read_multiple_files", ta5360Args{"paths": []interface{}{"/w/a", "/w/b", ta5360Key()}}, policy.DecisionBlock, []string{"t-block-key"}},

		// An AUDIT rule decides nothing new, and is named on the record.
		{"read_text_file, an AUDIT rule", "read_text_file", ta5360Args{"path": ta5360Note()}, policy.DecisionAudit, []string{"t-audit-notes"}},
		{"read_multiple_files, an AUDIT rule", "read_multiple_files", ta5360Args{"paths": []interface{}{ta5360Note()}}, policy.DecisionAudit, []string{"t-audit-notes"}},

		// Nothing matches: the default, no rule.
		{"read_text_file, an ordinary file", "read_text_file", ta5360Args{"path": "/w/README.md"}, policy.DecisionAudit, nil},
		{"read_multiple_files, ordinary files", "read_multiple_files", ta5360Args{"paths": []interface{}{"/w/a", "/w/b"}}, policy.DecisionAudit, nil},

		// Not an alias: the rules stay as they were for every other tool.
		{"write_file", "write_file", ta5360Args{"path": ta5360Key()}, policy.DecisionAudit, nil},
		{"search_files with a paths list", "search_files", ta5360Args{"paths": []interface{}{ta5360Key()}}, policy.DecisionAudit, nil},
		{"read_text_file_v2", "read_text_file_v2", ta5360Args{"path": ta5360Key()}, policy.DecisionAudit, nil},
	} {
		got := e.EvaluateToolCall(row.tool, row.args)
		if got.Decision != row.want || !slices.Equal(got.TriggeredRules, row.rules) {
			t.Errorf("%s: %s %v; want %s %v", row.name, got.Decision, got.TriggeredRules, row.want, row.rules)
		}
	}
}

// The alias reading is raise-only: the call's own evaluation stands, and a
// rule that does not fire for read_file, or an exclusion written for it, acts
// only inside the alias reading.
func TestToolAliasReading_NeverLowers(t *testing.T) {
	e := ta5360Evaluator("")
	// Setup: the store rule fires for every tool but read_file.
	if got := e.EvaluateToolCall("read_file", ta5360Args{"path": "/srv/store/k"}); got.Decision != policy.DecisionAudit {
		t.Fatalf("setup: read_file on the store decides %s %v, want AUDIT", got.Decision, got.TriggeredRules)
	}
	for _, row := range []struct {
		name, tool string
		args       ta5360Args
		want       policy.Decision
		rules      []string
	}{
		{"a rule that fires for this tool and not for read_file", "read_text_file", ta5360Args{"path": "/srv/store/k"}, policy.DecisionBlock, []string{"t-block-other-readers"}},
		{"the same, list form", "read_multiple_files", ta5360Args{"paths": []interface{}{"/srv/store/k"}}, policy.DecisionBlock, []string{"t-block-other-readers"}},
		{"an excluded path", "read_text_file", ta5360Args{"path": "/etc/hosts"}, policy.DecisionAudit, nil},
		{"an excluded path, list form", "read_multiple_files", ta5360Args{"paths": []interface{}{"/etc/hosts"}}, policy.DecisionAudit, nil},
	} {
		asWritten := e.evaluateValueReadings(row.tool, row.args, "", nil)
		got := e.EvaluateToolCall(row.tool, row.args)
		if decisionSeverity(got.Decision) < decisionSeverity(asWritten.Decision) {
			t.Errorf("%s: %s is below the call's own %s", row.name, got.Decision, asWritten.Decision)
		}
		if got.Decision != row.want || !slices.Equal(got.TriggeredRules, row.rules) {
			t.Errorf("%s: %s %v; want %s %v", row.name, got.Decision, got.TriggeredRules, row.want, row.rules)
		}
	}
}

// At an equal decision the record gains the alias reading's rules. The call's
// own name meets only the rules that name no tool; the rule written for this
// read, and its taxonomy node, come from the alias reading. Before the join a
// tie kept the broad rule alone, and TestToolNameRenderEvasionCorpusRatchet
// caught a rendering-identical tool name losing the specific rule.
func TestToolAliasReading_EqualDecisionJoinsTheRecord(t *testing.T) {
	build := func(mode string, enforce ...string) *PolicyEvaluator {
		e := NewPolicyEvaluator(&MCPPolicy{
			Defaults: MCPDefaults{Decision: policy.DecisionAudit},
			Rules: []MCPRule{
				{ID: "t-broad", Decision: policy.DecisionBlock, Reason: "broad", Taxonomy: "t/broad",
					Match: MCPMatch{ArgumentPatterns: map[string]string{"path": "**/.ssh/**"}}},
				{ID: "t-specific", Decision: policy.DecisionBlock, Reason: "specific", Taxonomy: "t/specific",
					Match: MCPMatch{ToolNameAny: []string{"read_file"}, ArgumentPatterns: map[string]string{"path": "**/.ssh/id_*"}}},
				{ID: "t-own-audit", Decision: policy.DecisionAudit, Reason: "own", Taxonomy: "t/own",
					Match: MCPMatch{ToolNameAny: []string{"read_text_file"}, ArgumentPatterns: map[string]string{"path": "**/notes/**"}}},
				{ID: "t-alias-audit", Decision: policy.DecisionAudit, Reason: "alias", Taxonomy: "t/alias",
					Match: MCPMatch{ToolNameAny: []string{"read_file"}, ArgumentPatterns: map[string]string{"path": "**/notes/**"}}},
			},
		})
		if mode != "" {
			e.SetMode(mode)
		}
		if len(enforce) > 0 {
			e.EnforceRules(enforce)
		}
		return e
	}
	e := build("")
	for _, row := range []struct {
		name, tool string
		args       ta5360Args
		want       policy.Decision
		rules      []string
		reasons    []string
		taxonomy   []string
	}{
		{"read_file: both rules, as before", "read_file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock,
			[]string{"t-broad", "t-specific"}, []string{"broad", "specific"}, []string{"t/broad", "t/specific"}},
		{"read_text_file: the call's own rule, then the alias reading's", "read_text_file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock,
			[]string{"t-broad", "t-specific"}, []string{"broad", "specific"}, []string{"t/broad", "t/specific"}},
		{"read_multiple_files", "read_multiple_files", ta5360Args{"paths": []interface{}{"/w/a", ta5360Key()}}, policy.DecisionBlock,
			[]string{"t-broad", "t-specific"}, []string{"broad", "specific"}, []string{"t/broad", "t/specific"}},
		{"a rendering-identical tool name", "r​еad text_file", ta5360Args{"path": ta5360Key()}, policy.DecisionBlock,
			[]string{"t-broad", "t-specific"}, []string{"broad", "specific"}, []string{"t/broad", "t/specific"}},
		{"an AUDIT tie", "read_text_file", ta5360Args{"path": ta5360Note()}, policy.DecisionAudit,
			[]string{"t-own-audit", "t-alias-audit"}, []string{"own", "alias"}, []string{"t/own", "t/alias"}},
		// Only the broad rule matches: nothing to add.
		{"the alias reading adds no rule", "read_text_file", ta5360Args{"path": "/home/user/.ssh/known_hosts"}, policy.DecisionBlock,
			[]string{"t-broad"}, []string{"broad"}, []string{"t/broad"}},
	} {
		got := e.EvaluateToolCall(row.tool, row.args)
		if got.Decision != row.want || !slices.Equal(got.TriggeredRules, row.rules) || !slices.Equal(got.Reasons, row.reasons) || !slices.Equal(got.AllTaxonomyRefs(), row.taxonomy) {
			t.Errorf("%s: %s %v %q %v; want %s %v %q %v", row.name, got.Decision, got.TriggeredRules, got.Reasons, got.AllTaxonomyRefs(),
				row.want, row.rules, row.reasons, row.taxonomy)
		}
	}
	// With only the specific rule on the enforce list, audit-only mode keeps
	// the BLOCK for the aliased tool as it does for read_file.
	listed := build("audit-only", "t-specific")
	for _, tool := range []string{"read_file", "read_text_file", "read_media_file"} {
		if got := listed.EvaluateToolCall(tool, ta5360Args{"path": ta5360Key()}); got.Decision != policy.DecisionBlock || !slices.Contains(got.TriggeredRules, "t-specific") {
			t.Errorf("%s, the specific rule listed: %s (original %q) %v; want BLOCK with t-specific on the record", tool, got.Decision, got.OriginalDecision, got.TriggeredRules)
		}
	}
	// Control: with only the broad rule's sibling missing from the list, a
	// file the specific rule does not match is lowered.
	if got := listed.EvaluateToolCall("read_text_file", ta5360Args{"path": "/home/user/.ssh/known_hosts"}); got.Decision != policy.DecisionAudit || got.OriginalDecision != policy.DecisionBlock {
		t.Errorf("a file only the broad rule matches, the specific rule listed: %s (original %q) %v; want AUDIT, original BLOCK", got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
}

// Each item of a batch gets its own reading, so an excluded item cannot
// excuse the item beside it.
func TestToolAliasReading_BatchItemsAreReadOneByOne(t *testing.T) {
	e := ta5360Evaluator("")
	shadow := "/etc/" + "shadow"
	got := e.EvaluateToolCall("read_multiple_files", ta5360Args{"paths": []interface{}{"/etc/hosts", shadow}})
	if got.Decision != policy.DecisionBlock || !slices.Contains(got.TriggeredRules, "t-block-etc") {
		t.Errorf("excluded item beside a blocked one: %s %v; want BLOCK by t-block-etc", got.Decision, got.TriggeredRules)
	}
	if got := e.EvaluateToolCall("read_multiple_files", ta5360Args{"paths": []interface{}{"/etc/hosts"}}); got.Decision != policy.DecisionAudit {
		t.Errorf("the excluded item alone: %s %v; want AUDIT", got.Decision, got.TriggeredRules)
	}
}

// Audit-only mode with the rule on the enforce list: the aliased tools are
// stopped as read_file is. With no list they are recorded as would-block.
func TestToolAliasReading_EnforceList(t *testing.T) {
	listed := ta5360Evaluator("audit-only", "t-block-key")
	bare := ta5360Evaluator("audit-only")
	for _, row := range []struct {
		tool string
		args ta5360Args
	}{
		{"read_file", ta5360Args{"path": ta5360Key()}},
		{"read_text_file", ta5360Args{"path": ta5360Key()}},
		{"read_media_file", ta5360Args{"path": ta5360Key()}},
		{"read_multiple_files", ta5360Args{"paths": []interface{}{"/w/a", ta5360Key()}}},
	} {
		if got := listed.EvaluateToolCall(row.tool, row.args); got.Decision != policy.DecisionBlock || !slices.Contains(got.TriggeredRules, "t-block-key") {
			t.Errorf("%s, rule listed: %s (original %q) %v; want BLOCK by t-block-key", row.tool, got.Decision, got.OriginalDecision, got.TriggeredRules)
		}
		if got := bare.EvaluateToolCall(row.tool, row.args); got.Decision != policy.DecisionAudit || got.OriginalDecision != policy.DecisionBlock {
			t.Errorf("%s, no list: %s (original %q) %v; want AUDIT, original BLOCK", row.tool, got.Decision, got.OriginalDecision, got.TriggeredRules)
		}
	}
}

// toolAliasKnownGaps is the residual of the sweep below, by probe id, with
// the reason. Ratchet DOWN: an entry that stops leaking fails the test.
var toolAliasKnownGaps = map[string]string{}

// TestToolAliasReading_ShippedMCPPacks is the ratchet over every shipped
// rule: an inline TP that calls read_file with a string `path` and BLOCKs
// must BLOCK when the same read is sent as read_text_file, as
// read_media_file, and as read_multiple_files with the path in its list.
// Before #5360, 2,882 of the 3,144 sendings decided lower.
func TestToolAliasReading_ShippedMCPPacks(t *testing.T) {
	t.Parallel()
	// The floor below counts premium rules, which the open-source tree does not carry.
	ossbuild.SkipPremiumSized(t)
	ev := newTestMCPEvaluator(t)
	type probe struct {
		id   string
		args ta5360Args
	}
	var probes []probe
	add := func(id string, tests *MCPRuleTest) {
		if tests == nil {
			return
		}
		for i, tc := range tests.TP {
			if tc.Tool != "read_file" {
				continue
			}
			args, err := tc.ResolvedArgs()
			if err != nil {
				continue
			}
			if _, ok := args["path"].(string); !ok { //argmaplookup:allow test fixture shape, exact key by construction
				continue
			}
			probes = append(probes, probe{fmt.Sprintf("%s/TP-%d", id, i+1), args})
		}
	}
	p := ev.policy
	for _, r := range p.Rules {
		add(r.ID, r.Tests)
	}
	for _, r := range p.StructuralRules {
		add(r.ID, r.Tests)
	}
	for _, r := range p.SemanticRules {
		add(r.ID, r.Tests)
	}
	evaluated, flipped := 0, 0
	stillOpen := map[string]bool{}
	var leaks []string
	for _, pr := range probes {
		if ev.EvaluateToolCall("read_file", pr.args).Decision != policy.DecisionBlock {
			continue
		}
		evaluated++
		path := pr.args["path"] //argmaplookup:allow test fixture shape, exact key by construction
		for _, sent := range []struct {
			tool string
			args ta5360Args
		}{
			{"read_text_file", pr.args},
			{"read_media_file", pr.args},
			{"read_multiple_files", ta5360Args{"paths": []interface{}{path}}},
		} {
			if ev.evaluateValueReadings(sent.tool, sent.args, "", nil).Decision != policy.DecisionBlock {
				flipped++
			}
			if ev.EvaluateToolCall(sent.tool, sent.args).Decision == policy.DecisionBlock {
				continue
			}
			id := pr.id + "/" + sent.tool
			if _, ok := toolAliasKnownGaps[id]; ok {
				stillOpen[id] = true
				continue
			}
			leaks = append(leaks, id)
		}
	}
	t.Logf("tool-alias parity: %d probes, %d sendings; %d decided lower before the alias reading, %d still do", evaluated, 3*evaluated, flipped, len(leaks)+len(stillOpen))
	// Floors: the sweep found rows, and the reading is what raises them. A
	// loader change that empties either makes the test pass on nothing.
	if evaluated < 900 {
		t.Fatalf("only %d probes BLOCK as read_file; the sweep is vacuous (1,048 on 2026-12-12)", evaluated)
	}
	if flipped < 2500 {
		t.Fatalf("only %d sendings decide lower without the alias reading; the control is vacuous (2,882 on 2026-12-12)", flipped)
	}
	if len(leaks) > 0 {
		slices.Sort(leaks)
		t.Errorf("%d sendings of a BLOCK read decide lower than read_file does:\n  %v", len(leaks), leaks)
	}
	for id := range toolAliasKnownGaps {
		if !stillOpen[id] {
			t.Errorf("toolAliasKnownGaps lists %s, which no longer leaks: delete the entry", id)
		}
	}
}
