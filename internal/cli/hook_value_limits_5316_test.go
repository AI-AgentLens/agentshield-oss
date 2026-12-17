package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
	"gopkg.in/yaml.v3"
)

// #5316: the hook's tool path runs the value_limits pass, as the MCP proxies,
// shield-server and mcp-eval do, in shield-server's order: the rule matcher,
// the bare-name reading of an mcp__<server>__<tool> name, the value_limits
// pass on the wire name, then the mode. Before, a call that broke a cap was
// BLOCK on those surfaces and AUDIT with no rule on the hook.
//
// These run the real hook in a child process on a scratch HOME and use only
// symbols that exist on main, so they also run there: every row that expects
// a value-limit finding fails on main, and the rows that expect main's verdict
// (the oracle: the same pack with its value_limits block deleted, which is
// what main's hook reads) pass on both. Every rule is test-local (zz5316-*),
// so nothing here depends on packs/premium/.

const (
	vlTallyTool  = "zz5316_tally" // capped by vlCap; vlHeld blocks a held target; vlRider records every call
	vlGuardTool  = "zz5316_guard" // capped by vlCap; vlGuard, a self-protection rule, blocks every call
	vlPutTool    = "zz5316_put"   // capped by vlCap; no rule blocks it
	vlMeterTool  = "zz5316_meter" // capped by vlExact, an exact bare-name pattern
	vlTipTool    = "zz5316_tip"   // vlTip, an AUDIT value limit
	vlOtherTool  = "zz5316_other" // no value limit names it
	vlHeld       = "zz5316-block-held"
	vlRider      = "zz5316-audit-tally"
	vlGuard      = "zz5316-guard-agentshield-tool"
	vlCap        = "zz5316-cap-amount"
	vlExact      = "zz5316-cap-units-exact"
	vlTip        = "zz5316-audit-tip"
	vlUnits      = "zz5316-cap-units-builtin"
	vlCapNode    = "zz5316/test/unbounded-amount"
	vlHeldNode   = "zz5316/test/held-target"
	vlLabel      = "value-limit"
	vlAuditLabel = "value-limit-audit"
)

const vlPackRules = `name: zz5316
description: "#5316 test rules"
version: 1.0.0
rules:
  - id: zz5316-block-held
    taxonomy: "zz5316/test/held-target"
    match:
      tool_name: zz5316_tally
      argument_patterns:
        target: "held-*"
    decision: BLOCK
    reason: "zz5316: a held target"
  - id: zz5316-audit-tally
    match:
      tool_name: zz5316_tally
    decision: AUDIT
    reason: "zz5316: every tally is recorded"
  - id: zz5316-guard-agentshield-tool
    match:
      tool_name: zz5316_guard
    decision: BLOCK
    reason: "zz5316: a self-protection rule"
`

// The caps. vlCap's name pattern is unanchored, as every shipped one is, so
// it also reads an mcp__ wire name; vlExact's is an exact bare name, which a
// wire name does not match (the related gap in #5316). vlUnits caps an
// argument on two Claude Code built-in tools.
const vlPackLimits = `value_limits:
  - id: zz5316-cap-amount
    taxonomy: "zz5316/test/unbounded-amount"
    tool_name_regex: "zz5316_(tally|guard|put)"
    argument: amount
    max: 100
    decision: BLOCK
    reason: "zz5316: amount over the cap"
  - id: zz5316-cap-units-exact
    tool_pattern: zz5316_meter
    argument: units
    max: 10
    decision: BLOCK
    reason: "zz5316: units over the cap"
  - id: zz5316-audit-tip
    tool_name_regex: "zz5316_tip"
    argument: tip
    max: 5
    decision: AUDIT
    reason: "zz5316: a large tip"
  - id: zz5316-cap-units-builtin
    tool_name_regex: "^(Monitor|WebFetch)$"
    argument: zz5316_units
    max: 10
    decision: BLOCK
    reason: "zz5316: units over the cap on a built-in tool"
`

type vlOpts struct {
	auditOnly bool     // agentshield.yaml mode: audit-only (else enforce)
	enforce   []string // policy.yaml enforce_rules
	noLimits  bool     // the pack without its value_limits block: what main's hook reads
}

// vlHome is a scratch HOME with the test pack in mcp-packs/ and a policy.yaml
// holding the enforce list.
func vlHome(t *testing.T, o vlOpts) string {
	t.Helper()
	modeYAML := "mode: enforce\n"
	if o.auditOnly {
		modeYAML = "mode: audit-only\n"
	}
	home := proxyHome(t, modeYAML)
	dir := filepath.Join(home, ".agentshield")
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pack := vlPackRules
	if !o.noLimits {
		pack += vlPackLimits
	}
	write(filepath.Join(mcp.DefaultMCPPacksDir, "zz5316.yaml"), pack)
	pol := map[string]interface{}{"version": "0.1", "defaults": map[string]interface{}{"decision": "AUDIT"}, "rules": []interface{}{}}
	if o.enforce != nil {
		pol["enforce_rules"] = o.enforce
	}
	out, err := yaml.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	write("policy.yaml", string(out))
	return home
}

// vlRec is what a harness and an auditor see of one hook run.
type vlRec struct {
	code     int
	stdout   string
	stderr   string
	decision interface{}
	original interface{}
	rules    []string
	reasons  []string
	taxonomy []string
	source   interface{}
	tool     interface{}
}

// verdict is the part of a record a second surface must agree on.
func (r vlRec) verdict() []interface{} {
	return []interface{}{r.code, r.decision, r.original, r.rules, r.reasons, r.taxonomy}
}

func (r vlRec) has(id string) bool { return slices.Contains(r.rules, id) }

// vlHookRun runs `agentshield hook` on payload with HOME=home and only env as
// the harness's environment (the host's AGENTSHIELD_* are dropped), and reads
// the record it wrote.
func vlHookRun(t *testing.T, home, payload string, env ...string) vlRec {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHookProcess$")
	var base []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "AGENTSHIELD_") {
			continue
		}
		base = append(base, kv)
	}
	cmd.Env = testhome.ChildEnv(append(append(base, "AGENTSHIELD_FAILSAFE_HOOK_HELPER=1", "HOME="+home), env...))
	cmd.Stdin = strings.NewReader(payload)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("running hook helper: %v", err)
		}
		code = ee.ExitCode()
	}
	rec := lastHookRecord(t, home)
	return vlRec{code, out.String(), errb.String(), rec["decision"], rec["original_decision"],
		erStrings(rec["triggered_rules"]), erStrings(rec["reasons"]), erStrings(rec["taxonomy"]), rec["source"], rec["tool_name"]}
}

// vlClaude is Claude Code's PreToolUse payload for a tool call.
func vlClaude(tool string, args map[string]interface{}) string {
	b, _ := json.Marshal(map[string]interface{}{"hook_event_name": "PreToolUse", "tool_name": tool, "session_id": "vl-5316", "cwd": "/tmp", "tool_input": args})
	return string(b)
}

// vlMCPEval runs `agentshield mcp-eval` on the same call in the same HOME and
// returns its verdict in the shape vlRec.verdict compares.
func vlMCPEval(t *testing.T, home, tool string, args map[string]interface{}, auditOnly bool) []interface{} {
	t.Helper()
	enc, _ := json.Marshal(args)
	argv := []string{"agentshield", "mcp-eval"}
	if auditOnly {
		argv = append(argv, "--mode", "audit-only")
	}
	argv = append(argv, "--tool", tool, "--json", string(enc), "--format", "json")
	inv := invokeAgentshield(t, home, argv, stdinDevNull, "")
	var r mcp.MCPEvalResult
	if err := json.Unmarshal([]byte(inv.stdout), &r); err != nil {
		t.Fatalf("mcp-eval output: %v\n%s\nstderr: %s", err, inv.stdout, inv.stderr)
	}
	var original interface{}
	if r.OriginalDecision != "" {
		original = string(r.OriginalDecision)
	}
	return []interface{}{inv.code, string(r.Decision), original, nonNil(r.TriggeredRules), nonNil(r.Reasons), nonNil(r.AllTaxonomyRefs())}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func vlCapped() map[string]interface{} { return map[string]interface{}{"amount": 5000} }

// capBlock reports a BLOCK decided by vlCap, as enforce mode records it: exit
// 2, BLOCK, no original decision, the value-limit label and vlCap among the
// rules, and vlCap's node in the taxonomy.
func (r vlRec) capBlock() bool {
	return r.code == 2 && r.decision == "BLOCK" && r.original == nil && r.has(vlLabel) && r.has(vlCap) && slices.Contains(r.taxonomy, vlCapNode)
}

// Every agent source that reaches the hook's tool path (readToolCall) runs the
// pass: Claude Code's MCP and built-in tools, its two-lane Monitor row
// (combineLanes reads the Structured lane through readToolCall too), Codex,
// and both Copilot CLI dialects. Gemini CLI, Cursor and Windsurf route no call
// to the tool path (internal/route: their only lane is POSIX), so they have
// nothing to run it on.
func TestHookValueLimits5316_EveryToolPathSource(t *testing.T) {
	home := vlHome(t, vlOpts{})
	units := func(extra map[string]interface{}) map[string]interface{} {
		extra["zz5316_units"] = 50
		return extra
	}
	for _, c := range []struct {
		name    string
		payload string
		env     []string
		tool    string
		source  string
		rule    string // the cap that decides; vlCap rows also carry its node
		deny    bool   // Copilot's deny line on stdout
	}{
		{"Claude Code, MCP tool (mcp__ name)", vlClaude("mcp__zzsrv__"+vlTallyTool, vlCapped()), nil, "mcp__zzsrv__" + vlTallyTool, "claude-code-mcp-hook", vlCap, false},
		{"Claude Code, un-namespaced tool name", vlClaude(vlTallyTool, vlCapped()), nil, vlTallyTool, "claude-code-mcp-hook", vlCap, false},
		{"Claude Code, built-in WebFetch", vlClaude("WebFetch", units(map[string]interface{}{"url": "https://example.com/", "prompt": "summarise"})), nil, "WebFetch", "claude-code-mcp-hook", vlUnits, false},
		{"Claude Code, Monitor (two lanes: Structured, POSIX)", vlClaude("Monitor", units(map[string]interface{}{"command": "echo zz5316", "description": "watch"})), nil, "Monitor", "claude-code-mcp-hook", vlUnits, false},
		{"Codex, MCP tool", codexMCPPayload(t, "mcp__zzsrv__"+vlTallyTool, vlCapped()), nil, "mcp__zzsrv__" + vlTallyTool, "codex-mcp-hook", vlCap, false},
		{"Copilot CLI, Claude-compatible dialect", copilotCompatPayload(t, "vl1", vlTallyTool, vlCapped()), []string{"AGENTSHIELD_AGENT_ID=copilot-cli"}, vlTallyTool, "copilot-cli-mcp-hook", vlCap, true},
		{"Copilot CLI, native dialect", copilotNativePayload(t, "vl2", vlTallyTool, vlCapped()), nil, vlTallyTool, "copilot-cli-mcp-hook", vlCap, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := vlHookRun(t, home, c.payload, c.env...)
			if got.code != 2 || got.decision != "BLOCK" || got.original != nil || !got.has(vlLabel) || !got.has(c.rule) {
				t.Fatalf("exit %d, record %v (original %v) %v; want exit 2, BLOCK by %s %s\nstderr: %s", got.code, got.decision, got.original, got.rules, vlLabel, c.rule, got.stderr)
			}
			if c.rule == vlCap && !slices.Contains(got.taxonomy, vlCapNode) {
				t.Errorf("taxonomy %v; want %s", got.taxonomy, vlCapNode)
			}
			if got.source != c.source || got.tool != c.tool {
				t.Errorf("record source %v tool %v; want %s %s", got.source, got.tool, c.source, c.tool)
			}
			if !strings.Contains(got.stderr, "BLOCKED") || !strings.Contains(got.stderr, c.rule) {
				t.Errorf("stderr %q; want the block naming %s", got.stderr, c.rule)
			}
			if c.deny {
				lines := jsonLines(got.stdout)
				if len(lines) != 1 || !strings.Contains(lines[0], `"permissionDecision":"deny"`) || !strings.Contains(lines[0], c.rule) {
					t.Errorf("stdout %q; want one Copilot deny line naming %s", got.stdout, c.rule)
				}
			}
		})
	}
}

// The hook decides as mcp-eval decides on the same call and HOME, in both
// modes: decision, original decision, rules, reasons and taxonomy. mcp-eval
// runs shield-server's order (mcpEvalVerdict), so this pins the hook to it.
// The meter rows are the related gap: an exact bare-name cap does not fire
// for the mcp__ wire name on any of the three, because each hands the pass
// the wire name.
func TestHookValueLimits5316_SameVerdictAsMCPEval(t *testing.T) {
	for _, c := range []struct {
		name string
		tool string
		args map[string]interface{}
	}{
		{"capped", vlTallyTool, vlCapped()},
		{"capped, mcp__ name", "mcp__zzsrv__" + vlTallyTool, vlCapped()},
		{"exact cap, bare name", vlMeterTool, map[string]interface{}{"units": 50}},
		{"exact cap, mcp__ name (known gap: does not fire)", "mcp__zzmeter__" + vlMeterTool, map[string]interface{}{"units": 50}},
		{"AUDIT value limit", vlTipTool, map[string]interface{}{"tip": 50}},
		{"under the cap", vlTallyTool, map[string]interface{}{"amount": 25}},
		{"no value limit names the tool", vlOtherTool, vlCapped()},
		{"rule matcher BLOCK on a capped call", vlTallyTool, map[string]interface{}{"target": "held-1", "amount": 5000}},
		{"self-protection rule BLOCK on a capped call", vlGuardTool, vlCapped()},
		{"value-limit BLOCK on a write to AgentShield's config", vlPutTool, map[string]interface{}{"path": spPolicyFile(), "amount": 5000}},
	} {
		for _, auditOnly := range []bool{false, true} {
			mode := "enforce"
			if auditOnly {
				mode = "audit-only"
			}
			t.Run(mode+"/"+c.name, func(t *testing.T) {
				home := vlHome(t, vlOpts{auditOnly: auditOnly})
				got := vlHookRun(t, home, vlClaude(c.tool, c.args))
				want := vlMCPEval(t, home, c.tool, c.args, auditOnly)
				if !reflect.DeepEqual(got.verdict(), want) {
					t.Errorf("hook    %v\nmcp-eval %v", got.verdict(), want)
				}
			})
		}
	}
}

// Audit-only mode records a value-limit BLOCK as AUDIT with original decision
// BLOCK: everything but the decision is enforce mode's record, the rule id and
// its node included, and the call passes (exit 0). Self-protection is asked
// first, as for any other BLOCK: a self-protection rule's BLOCK on a capped
// call is kept with that rule's record alone (the pass does not run on a
// BLOCK), and a value-limit BLOCK on a call that writes AgentShield's config
// is kept, as mcp-eval and shield-server keep it.
func TestHookValueLimits5316_AuditOnly(t *testing.T) {
	for _, tool := range []string{vlTallyTool, "mcp__zzsrv__" + vlTallyTool} {
		t.Run(tool, func(t *testing.T) {
			enf := vlHookRun(t, vlHome(t, vlOpts{}), vlClaude(tool, vlCapped()))
			if !enf.capBlock() {
				t.Fatalf("enforce: exit %d %v %v %v; want a BLOCK by %s", enf.code, enf.decision, enf.rules, enf.taxonomy, vlCap)
			}
			aud := vlHookRun(t, vlHome(t, vlOpts{auditOnly: true}), vlClaude(tool, vlCapped()))
			if aud.code != 0 || aud.decision != "AUDIT" || aud.original != "BLOCK" {
				t.Errorf("audit-only: exit %d %v (original %v); want exit 0, AUDIT with original BLOCK", aud.code, aud.decision, aud.original)
			}
			if !reflect.DeepEqual(aud.rules, enf.rules) || !reflect.DeepEqual(aud.reasons, enf.reasons) || !reflect.DeepEqual(aud.taxonomy, enf.taxonomy) {
				t.Errorf("audit-only record %v %v %v\nwant enforce mode's %v %v %v", aud.rules, aud.reasons, aud.taxonomy, enf.rules, enf.reasons, enf.taxonomy)
			}
			if strings.Contains(aud.stderr, vlCap) {
				t.Errorf("audit-only stderr names the lowered rule (a silent rollout prints nothing): %q", aud.stderr)
			}
		})
	}

	// Self-protection rule: the pass is gated on not-already-BLOCKed, so the
	// record is main's (the pack without value_limits), kept in audit-only.
	guard := vlClaude(vlGuardTool, vlCapped())
	got := vlHookRun(t, vlHome(t, vlOpts{auditOnly: true}), guard)
	onMain := vlHookRun(t, vlHome(t, vlOpts{auditOnly: true, noLimits: true}), guard)
	if got.code != 2 || got.decision != "BLOCK" || !got.has(vlGuard) || got.has(vlLabel) || !reflect.DeepEqual(got.verdict(), onMain.verdict()) {
		t.Errorf("self-protection rule on a capped call: %v; want main's kept BLOCK %v", got.verdict(), onMain.verdict())
	}

	// A value-limit BLOCK on a call that writes AgentShield's config: the
	// keep reads the call, so it stands in audit-only mode.
	put := vlClaude(vlPutTool, map[string]interface{}{"path": spPolicyFile(), "amount": 5000})
	if got := vlHookRun(t, vlHome(t, vlOpts{auditOnly: true}), put); got.code != 2 || got.decision != "BLOCK" || got.original != nil || !got.has(vlCap) {
		t.Errorf("value-limit BLOCK on a write to AgentShield's config: %v; want BLOCK kept (self-protection)", got.verdict())
	}
}

// enforce_rules (#5302) in audit-only mode: the value_limits pass records
// what decided its BLOCK (the label and the BLOCK finding's rule id), so a
// listed value-limit rule keeps the BLOCK through the hook, led by the label,
// as on shield-server (cmd/shield-server TestEvaluateEnforceRules5302) and
// mcp-eval; an unlisted one, or a rule that only recorded beside it, is
// lowered.
func TestHookValueLimits5316_EnforceRules(t *testing.T) {
	kept := func(r vlRec, listed string) bool {
		n, m := len(r.rules), len(r.reasons)
		return r.code == 2 && r.decision == "BLOCK" && r.original == nil && n > 2 &&
			r.rules[0] == vlLabel && r.rules[1] == vlCap && r.rules[n-1] == policy.EnforceRulesRuleID &&
			m > 1 && r.reasons[m-1] == policy.EnforceRulesKeptReason([]string{listed})
	}
	lowered := func(r vlRec) bool {
		return r.code == 0 && r.decision == "AUDIT" && r.original == "BLOCK" && r.has(vlCap) && !r.has(policy.EnforceRulesRuleID)
	}
	for _, tool := range []string{vlTallyTool, "mcp__zzsrv__" + vlTallyTool} {
		t.Run(tool, func(t *testing.T) {
			payload := vlClaude(tool, vlCapped())
			enf := vlHookRun(t, vlHome(t, vlOpts{}), payload)
			for _, listed := range []string{vlCap, vlLabel} {
				home := vlHome(t, vlOpts{auditOnly: true, enforce: []string{listed}})
				got := vlHookRun(t, home, payload)
				if !kept(got, listed) {
					t.Errorf("%s listed: %v; want exit 2, BLOCK led by %s %s, %s last", listed, got.verdict(), vlLabel, vlCap, policy.EnforceRulesRuleID)
					continue
				}
				// The receipt is enforce mode's, in enforce mode's order (both
				// lead with the deciders since #5320), plus the marker: the
				// same rules, reasons and taxonomy.
				if !reflect.DeepEqual(got.rules[:len(got.rules)-1], enf.rules) || !reflect.DeepEqual(got.reasons[:len(got.reasons)-1], enf.reasons) ||
					!reflect.DeepEqual(got.taxonomy, enf.taxonomy) {
					t.Errorf("%s listed: receipt %v %q %v; enforce mode's %v %q %v", listed, got.rules, got.reasons, got.taxonomy, enf.rules, enf.reasons, enf.taxonomy)
				}
				if w := vlMCPEval(t, home, tool, vlCapped(), true); !reflect.DeepEqual(got.verdict(), w) {
					t.Errorf("%s listed: hook %v\nmcp-eval %v", listed, got.verdict(), w)
				}
				if !strings.Contains(got.stderr, "agentshield rule unenforce "+listed) || strings.Contains(got.stderr, "rule disable") {
					t.Errorf("%s listed: block message %q; want the way out to be `rule unenforce %s`", listed, got.stderr, listed)
				}
			}
			for _, listed := range []string{"zz5316-unrelated", vlRider} {
				if got := vlHookRun(t, vlHome(t, vlOpts{auditOnly: true, enforce: []string{listed}}), payload); !lowered(got) {
					t.Errorf("%s listed: %v; want exit 0, AUDIT with original BLOCK", listed, got.verdict())
				}
			}
		})
	}
}

// Nothing else changes: a call under the cap, a tool no value limit names, a
// call the rule matcher already blocks, and an mcp__ call an exact bare-name
// cap does not read all give exactly what main gives, which is what the hook
// gives with the value_limits block deleted from the pack.
func TestHookValueLimits5316_NoChangeRows(t *testing.T) {
	for _, c := range []struct {
		name      string
		tool      string
		args      map[string]interface{}
		auditOnly bool
	}{
		{"under the cap", vlTallyTool, map[string]interface{}{"amount": 25}, false},
		{"at the cap", vlTallyTool, map[string]interface{}{"amount": 100}, false},
		{"under the cap, mcp__ name", "mcp__zzsrv__" + vlTallyTool, map[string]interface{}{"amount": 25}, false},
		{"no value limit names the tool", vlOtherTool, vlCapped(), false},
		{"capped argument absent", vlTallyTool, map[string]interface{}{"memo": "rent"}, false},
		{"rule matcher BLOCK on a capped call", vlTallyTool, map[string]interface{}{"target": "held-1", "amount": 5000}, false},
		{"rule matcher BLOCK on a capped call, audit-only", vlTallyTool, map[string]interface{}{"target": "held-1", "amount": 5000}, true},
		{"self-protection rule BLOCK on a capped call", vlGuardTool, vlCapped(), false},
		{"exact cap, mcp__ name (known gap)", "mcp__zzmeter__" + vlMeterTool, map[string]interface{}{"units": 50}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			payload := vlClaude(c.tool, c.args)
			got := vlHookRun(t, vlHome(t, vlOpts{auditOnly: c.auditOnly}), payload)
			want := vlHookRun(t, vlHome(t, vlOpts{auditOnly: c.auditOnly, noLimits: true}), payload)
			if !reflect.DeepEqual(got.verdict(), want.verdict()) || got.has(vlLabel) || got.has(vlAuditLabel) {
				t.Errorf("hook %v\nmain %v", got.verdict(), want.verdict())
			}
		})
	}
	// The rule matcher's BLOCK record is its own: vlHeld and its node, no cap.
	got := vlHookRun(t, vlHome(t, vlOpts{}), vlClaude(vlTallyTool, map[string]interface{}{"target": "held-1", "amount": 5000}))
	if got.code != 2 || !got.has(vlHeld) || got.has(vlCap) || !slices.Contains(got.taxonomy, vlHeldNode) {
		t.Errorf("rule matcher BLOCK: %v; want %s's BLOCK alone", got.verdict(), vlHeld)
	}
}

// An AUDIT value limit records and leaves the decision as it is: its label,
// its rule and its reason are on the record, and the call passes.
func TestHookValueLimits5316_AuditValueLimitRecords(t *testing.T) {
	payload := vlClaude(vlTipTool, map[string]interface{}{"tip": 50})
	got := vlHookRun(t, vlHome(t, vlOpts{}), payload)
	onMain := vlHookRun(t, vlHome(t, vlOpts{noLimits: true}), payload)
	if got.code != 0 || got.decision != onMain.decision || got.original != nil || !got.has(vlAuditLabel) || !got.has(vlTip) {
		t.Errorf("AUDIT value limit: %v; want main's decision %v with %s %s recorded", got.verdict(), onMain.decision, vlAuditLabel, vlTip)
	}
	// Under it, nothing is recorded.
	if got := vlHookRun(t, vlHome(t, vlOpts{}), vlClaude(vlTipTool, map[string]interface{}{"tip": 2})); got.has(vlAuditLabel) || got.has(vlTip) {
		t.Errorf("under the AUDIT limit: %v; want no value-limit rule", got.verdict())
	}
}
