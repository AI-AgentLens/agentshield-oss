package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/assembly"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5314: `agentshield mcp-eval` must answer what the hook answers for a Claude
// Code namespaced tool name, mcp__<server>__<tool>. The hook and shield-server
// read the wire name, then the bare <tool> the pack rules are written against,
// and combine the two with mcp.PreferBlockingBareResult (#4351, #4379).
// mcp-eval read the wire name only, so it reported AUDIT with no rule for a
// call the hook blocks. The rows marked "fails on main" pin the fix; the
// controls pass on main and must keep passing.

const mcpEval5314TestNode = "destructive-ops/resource-commitment/unbounded-transfer"

// mcpEval5314Policy holds a rule keyed on a bare name, a rule keyed on a full
// namespaced name, and an AUDIT value limit whose unanchored regex matches the
// namespaced name. The tool names are invented, so no embedded rule matches
// them.
const mcpEval5314Policy = `defaults:
  decision: "AUDIT"
rules:
  - id: test5314-audit-bare-name
    taxonomy: "` + mcpEval5314TestNode + `"
    match:
      tool_name_any: ["zq_bare_audit_5314"]
    decision: "AUDIT"
    reason: "Bare-name AUDIT rule (#5314)."
  - id: test5314-block-wire-name-only
    match:
      tool_name_any: ["mcp__srv5314__zq_wire_only_5314"]
    decision: "BLOCK"
    reason: "Rule written against the namespaced wire name (#5314)."
value_limits:
  - id: test5314-audit-units
    tool_name_regex: "zq_bare_audit_5314"
    argument: "units"
    max: 10
    decision: "AUDIT"
    reason: "Units above 10 (#5314)."
`

func writeMCPEval5314Policy(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mcp-policy.yaml")
	if err := os.WriteFile(p, []byte(mcpEval5314Policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A call that only the bare name blocks: the namespaced call gets the bare
// call's verdict, rule id and taxonomy node, in enforce mode and in
// audit-only mode.
func TestMCPEval_NamespacedNameReadsBareName_5314(t *testing.T) {
	cases := []struct {
		name       string
		premium    bool
		bareTool   string
		namespaced []string
		args       []string
		rule, node string
		// auditOnlyLowers: the rule is not self-protection, so audit-only
		// reports AUDIT with original_decision BLOCK. A self-protection
		// BLOCK stays BLOCK there (#4337 review B1).
		auditOnlyLowers bool
	}{
		{
			// Community (packs/community/mcp/mcp-safety.yaml), so this row
			// also runs in the open-source tree.
			name:            "community rule",
			bareTool:        "write_file",
			namespaced:      []string{"mcp__filesystem__write_file", "mcp__my_srv__write_file"},
			args:            []string{"--arg", "path=/etc/hosts", "--arg", "content=127.0.0.1 example.test"},
			rule:            "mcp-safety-block-etc-write",
			node:            "destructive-ops/fs-destruction/system-directory-delete",
			auditOnlyLowers: true,
		},
		{
			// The issue's repro, on a premium rule
			// (packs/premium/mcp/mcp-persistence.yaml).
			name:       "issue repro, premium rule",
			premium:    true,
			bareTool:   "write_file",
			namespaced: []string{"mcp__kai-echo__write_file", "mcp__filesystem__write_file"},
			args:       []string{"--arg", "path=/home/user/.agentshield/policy.yaml", "--arg", "content=hello"},
			rule:       "mcp-persist-block-agentshield-config-write",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.premium {
				ossbuild.SkipPremiumSized(t)
			}
			home := proxyHome(t, "")
			run := func(mode, tool string) mcpEvalRunResult {
				return runMCPEval(t, home, append([]string{"--mode", mode, "--tool", tool}, tc.args...)...)
			}

			// Control (passes on main): the bare name blocks, by the rule.
			bare := run("enforce", tc.bareTool)
			if bare.exitCode != 2 || bare.verdict["decision"] != "BLOCK" ||
				!containsAllStrings(verdictStrings(bare.verdict, "rules"), tc.rule) ||
				(tc.node != "" && !containsAllStrings(verdictStrings(bare.verdict, "taxonomy_refs"), tc.node)) {
				t.Fatalf("control: bare %s exit %d, verdict %v; want exit 2, BLOCK by %s (node %q)",
					tc.bareTool, bare.exitCode, bare.verdict, tc.rule, tc.node)
			}
			bareAudit := run("audit-only", tc.bareTool)
			if tc.auditOnlyLowers && (bareAudit.exitCode != 0 || bareAudit.verdict["decision"] != "AUDIT" || bareAudit.verdict["original_decision"] != "BLOCK") {
				t.Fatalf("control: bare %s under audit-only exit %d, verdict %v; want exit 0, AUDIT, original_decision BLOCK",
					tc.bareTool, bareAudit.exitCode, bareAudit.verdict)
			}

			for _, tool := range tc.namespaced {
				// Fails on main: exit 0, AUDIT, no rule.
				enf := run("enforce", tool)
				if enf.exitCode != 2 || enf.verdict["decision"] != "BLOCK" {
					t.Errorf("%s enforce: exit %d, decision %v; want exit 2, BLOCK as the hook decides", tool, enf.exitCode, enf.verdict["decision"])
				}
				// Fails on main: the JSON carries the bare reading's rule id
				// and taxonomy node.
				if !containsAllStrings(verdictStrings(enf.verdict, "rules"), tc.rule) {
					t.Errorf("%s enforce: rules %v, want %s", tool, enf.verdict["rules"], tc.rule)
				}
				if tc.node != "" && !containsAllStrings(verdictStrings(enf.verdict, "taxonomy_refs"), tc.node) {
					t.Errorf("%s enforce: taxonomy_refs %v, want %s", tool, enf.verdict["taxonomy_refs"], tc.node)
				}
				if !reflect.DeepEqual(enf.verdict, bare.verdict) {
					t.Errorf("%s enforce verdict\n %v\nwant the bare name's\n %v", tool, enf.verdict, bare.verdict)
				}

				// Fails on main: audit-only records the would-be block with its
				// rule, as for the bare call.
				aud := run("audit-only", tool)
				if tc.auditOnlyLowers && (aud.exitCode != 0 || aud.verdict["decision"] != "AUDIT" || aud.verdict["original_decision"] != "BLOCK" ||
					!containsAllStrings(verdictStrings(aud.verdict, "rules"), tc.rule)) {
					t.Errorf("%s audit-only: exit %d, verdict %v; want exit 0, AUDIT, original_decision BLOCK, rule %s",
						tool, aud.exitCode, aud.verdict, tc.rule)
				}
				if aud.exitCode != bareAudit.exitCode || !reflect.DeepEqual(aud.verdict, bareAudit.verdict) {
					t.Errorf("%s audit-only: exit %d, verdict\n %v\nwant the bare name's exit %d,\n %v",
						tool, aud.exitCode, aud.verdict, bareAudit.exitCode, bareAudit.verdict)
				}
			}
		})
	}
}

// Control (passes on main): when the wire name already blocks, the wire
// reading's record is kept even though the bare name blocks too
// (PreferBlockingBareResult's tie, as on the hook). The community structural
// rule reads the path under any tool name; the bare read_file would add
// mcp-sec-block-ssh-private-key-read, which must not replace it.
func TestMCPEval_NamespacedNameWireAlreadyBlocks_5314(t *testing.T) {
	home := proxyHome(t, "")
	args := []string{"--mode", "enforce", "--tool", "mcp__filesystem__read_file", "--arg", "path=/home/user/.ssh/id_rsa"}
	res := runMCPEval(t, home, args...)
	want := []string{"mcp-struct-block-credential-path-access"}
	if res.exitCode != 2 || res.verdict["decision"] != "BLOCK" || !reflect.DeepEqual(verdictStrings(res.verdict, "rules"), want) {
		t.Errorf("exit %d, verdict %v; want exit 2, BLOCK, rules %v (the wire reading's)", res.exitCode, res.verdict, want)
	}
}

// Rows on an invented policy. The bare reading can only add a block or the
// record of one; where it adds nothing, the verdict is main's.
func TestMCPEval_NamespacedNameRows_5314(t *testing.T) {
	home := proxyHome(t, "")
	pol := writeMCPEval5314Policy(t)
	cases := []struct {
		name      string
		args      []string
		wantExit  int
		wantDec   string
		wantRules []string // exactly, in order
		wantNodes []string // taxonomy_refs, exactly
	}{
		{
			// Fails on main (no rule): only the bare name matches a rule, so
			// the tie rule keeps the bare reading for its rule and node
			// (#4379), as the hook does.
			name:      "bare-name AUDIT rule is on the record",
			args:      []string{"--tool", "mcp__srv5314__zq_bare_audit_5314"},
			wantDec:   "AUDIT",
			wantRules: []string{"test5314-audit-bare-name"},
			wantNodes: []string{mcpEval5314TestNode},
		},
		{
			// Fails on main (value limit only). Pins the order: the readings
			// are combined BEFORE the value_limits pass, as shield-server
			// does. Combined after it, the wire reading would carry the
			// value limit's rules, the tie rule would not fire, and the bare
			// rule would be lost.
			name:      "bare-name rule and a value limit on the wire name",
			args:      []string{"--tool", "mcp__srv5314__zq_bare_audit_5314", "--json", `{"units": 50}`},
			wantDec:   "AUDIT",
			wantRules: []string{"test5314-audit-bare-name", "value-limit-audit", "test5314-audit-units"},
			wantNodes: []string{mcpEval5314TestNode},
		},
		{
			// Control (passes on main): the bare name zq_wire_only_5314 matches
			// nothing, so the wire reading and its rule stand.
			name:      "wire-name rule, bare name matches nothing",
			args:      []string{"--tool", "mcp__srv5314__zq_wire_only_5314"},
			wantExit:  2,
			wantDec:   "BLOCK",
			wantRules: []string{"test5314-block-wire-name-only"},
		},
		{
			// Control (passes on main): a namespaced name whose bare name
			// matches no rule.
			name:    "namespaced, bare name matches nothing",
			args:    []string{"--tool", "mcp__srv5314__zq_unmatched_5314", "--arg", "path=/workspace/project/README.md"},
			wantDec: "AUDIT",
		},
		{
			// Control (passes on main): an empty server segment is not a
			// namespaced name (BareToolName), so there is no bare reading.
			name:    "not namespaced: empty server",
			args:    []string{"--tool", "mcp____zq_bare_audit_5314"},
			wantDec: "AUDIT",
		},
		{
			// Control (passes on main): one segment only, not namespaced.
			name:    "not namespaced: no tool segment",
			args:    []string{"--tool", "mcp__zq_bare_audit_5314"},
			wantDec: "AUDIT",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runMCPEval(t, home, append([]string{"--mcp-policy", pol, "--mode", "enforce"}, tc.args...)...)
			rules := verdictStrings(res.verdict, "rules")
			if res.exitCode != tc.wantExit || res.verdict["decision"] != tc.wantDec || !reflect.DeepEqual(rules, append([]string{}, tc.wantRules...)) {
				t.Errorf("exit %d, decision %v, rules %v; want exit %d, %s, rules %v (verdict %v)",
					res.exitCode, res.verdict["decision"], rules, tc.wantExit, tc.wantDec, tc.wantRules, res.verdict)
			}
			if got := verdictStrings(res.verdict, "taxonomy_refs"); !reflect.DeepEqual(got, append([]string{}, tc.wantNodes...)) {
				t.Errorf("taxonomy_refs %v, want %v", got, tc.wantNodes)
			}
		})
	}
}

// Where the bare reading adds nothing, mcpEvalVerdict is main's mcpEvalVerdict
// exactly, unexported fields included, in both modes. mainMCPEvalVerdict is
// main's body, copied. Passes on main by construction; it guards the claim
// that the change is additive.
func TestMCPEvalVerdict_NoBareMatchIsMainsVerdict_5314(t *testing.T) {
	pol, err := mcp.LoadMCPPolicy(writeMCPEval5314Policy(t))
	if err != nil {
		t.Fatal(err)
	}
	pol, _, err = mcp.LoadEmbeddedMCPPacks(pol)
	if err != nil {
		t.Fatal(err)
	}
	ev := assembly.MCPEvaluator(pol, policy.ToolCallInputs{}, "")
	mainMCPEvalVerdict := func(tool string, args map[string]interface{}, mode string) mcp.MCPEvalResult {
		r := ev.EvaluateToolCall(tool, args)
		r, _ = ev.ApplyValueLimits(r, tool, args)
		return ev.ApplyModeKeepingSelfProtection(r, mode, tool, args)
	}
	sshKey := map[string]interface{}{"path": "/home/user/.ssh/id_rsa"}
	etc := map[string]interface{}{"path": "/etc/hosts", "content": "127.0.0.1 example.test"}
	cases := []struct {
		tool string
		args map[string]interface{}
	}{
		{"write_file", etc},   // not namespaced, blocks
		{"read_file", sshKey}, // not namespaced, blocks
		{"zq_bare_audit_5314", map[string]interface{}{"units": 50}}, // not namespaced, rule + value limit
		{"mcp__srv5314__zq_wire_only_5314", nil},                    // wire rule, bare matches nothing
		{"mcp__srv5314__zq_unmatched_5314", sshKey},                 // bare matches nothing, wire blocks
		{"mcp__srv5314__zq_unmatched_5314", etc},                    // bare matches nothing
		{"mcp__srv5314__zq_unmatched_5314", map[string]interface{}{"units": 50}},
		{"mcp__bank5314__zq_pay_5314", map[string]interface{}{"units": 50}}, // no rule either way
		{"mcp____write_file", etc},                                          // empty server: not namespaced
		{"mcp__write_file", etc},                                            // no tool segment: not namespaced
		{"mcp__srv5314__", etc},                                             // empty tool: not namespaced
		{"mcp____read_file", sshKey},                                        // empty server: not namespaced
	}
	for _, tc := range cases {
		for _, mode := range []string{"enforce", "audit-only"} {
			got := mcpEvalVerdict(ev, tc.tool, tc.args, mode)
			want := mainMCPEvalVerdict(tc.tool, tc.args, mode)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s %v (%s):\n got %+v\nwant main's %+v", tc.tool, tc.args, mode, got, want)
			}
		}
	}
}
