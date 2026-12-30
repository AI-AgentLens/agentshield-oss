package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"gopkg.in/yaml.v3"
)

// #5302, through the real entry points: the policy's enforce_rules keep a
// BLOCK a listed rule decided in audit-only mode, on every CLI surface that
// applies the mode: the hook's POSIX lane (Bash), its PowerShell lane
// (Claude Code's PowerShell tool), its tool-call path, both MCP proxies,
// `agentshield check` and `agentshield mcp-eval` (shield-server has its own
// test in cmd/shield-server). Each surface gets a listed rule (kept, led by
// the enforce_rules id) and an unlisted one (AUDIT with original BLOCK).
//
// Every rule is test-local (zz5302-*) except the PowerShell row's, the
// community rule ps-block-remove-drive-root, which TestPowerShellLane_
// AuditOnlyKeepsSelfProtectionTwins already uses as its control.

const (
	erTool       = "zz5302_probe"
	erBlock      = "zz5302-block-probe"
	erAudit      = "zz5302-audit-probe"
	erShellRule  = "zz5302-shell-block"
	erShellOther = "zz5302-shell-other"
	erShellCmd   = "zz5302-shell now"
	erOtherCmd   = "zz5302-other now"
	erPSRule     = "ps-block-remove-drive-root"
)

const erPackYAML = `name: zz5302
description: "#5302 test rules"
version: 1.0.0
rules:
  - id: zz5302-block-probe
    taxonomy: "zz5302/test/held-target"
    match:
      tool_name: zz5302_probe
      argument_patterns:
        target: "held-*"
    decision: BLOCK
    reason: "zz5302: a held target"
  - id: zz5302-audit-probe
    match:
      tool_name: zz5302_probe
    decision: AUDIT
    reason: "zz5302: every probe is recorded"
`

type erOpts struct {
	enforce []string
	disable []string
	// enforceMode writes `mode: enforce` instead of audit-only: the oracle
	// for a kept BLOCK's receipt.
	enforceMode bool
	// managed writes managed.json, no agentshield.yaml, and the mode as the
	// SaaS pushes it: enforcement_mode in the synced policy.yaml.
	managed bool
}

// erHome is a scratch HOME in audit-only mode with the test pack in
// mcp-packs/ and a policy.yaml holding the two shell rules and the lists.
func erHome(t *testing.T, o erOpts) string {
	t.Helper()
	agentshieldYAML := "mode: audit-only\n"
	if o.enforceMode {
		agentshieldYAML = "mode: enforce\n"
	}
	if o.managed {
		agentshieldYAML = ""
	}
	home := proxyHome(t, agentshieldYAML)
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
	write(filepath.Join(mcp.DefaultMCPPacksDir, "zz5302.yaml"), erPackYAML)
	pol := map[string]interface{}{
		"version": "0.1",
		"rules": []map[string]interface{}{
			{"id": erShellRule, "taxonomy": "zz5302/test/shell-target", "match": map[string]interface{}{"command_regex": `^zz5302-shell\b`}, "decision": "BLOCK", "reason": "zz5302: the listed shell rule"},
			{"id": erShellOther, "match": map[string]interface{}{"command_regex": `^zz5302-other\b`}, "decision": "BLOCK", "reason": "zz5302: an unlisted shell rule"},
		},
	}
	if o.enforce != nil {
		pol["enforce_rules"] = o.enforce
	}
	if o.disable != nil {
		pol["disable_rules"] = o.disable
	}
	if o.managed {
		pol["enforcement_mode"] = "audit-only"
		write("managed.json", `{"managed": true}`)
	}
	out, err := yaml.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	write("policy.yaml", string(out))
	return home
}

// erRec is what a harness and an auditor see of one hook run.
type erRec struct {
	code     int
	decision interface{}
	original interface{}
	rules    []string
	reasons  []string
	taxonomy []string
	stderr   string
}

func erStrings(v interface{}) []string {
	list, _ := v.([]interface{})
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func erHookRun(t *testing.T, home, payload string) erRec {
	t.Helper()
	inv := invokeAgentshield(t, home, []string{"agentshield", "hook"}, stdinPipe, payload)
	rec := lastHookRecord(t, home)
	return erRec{inv.code, rec["decision"], rec["original_decision"], erStrings(rec["triggered_rules"]), erStrings(rec["reasons"]), erStrings(rec["taxonomy"]), inv.stderr}
}

// keptFor reports a kept BLOCK: exit 2, BLOCK, no original decision, id (the
// listed rule that decided) the record's first rule with its own reason
// first, and the enforce_rules marker after the rules that fired, with the
// line naming id as its reason.
func (r erRec) keptFor(id string) bool {
	n, m := len(r.rules), len(r.reasons)
	return r.code == 2 && r.decision == "BLOCK" && r.original == nil &&
		n > 1 && r.rules[0] == id && r.rules[n-1] == policy.EnforceRulesRuleID &&
		m > 1 && r.reasons[m-1] == policy.EnforceRulesKeptReason([]string{id}) && !strings.Contains(r.reasons[0], "enforce list")
}

// sameReceipt reports that kept, a BLOCK the list kept, carries what enforce
// mode records for the same call: the same rules (the marker aside) and the
// same taxonomy.
func (r erRec) sameReceipt(enf erRec) bool {
	return enf.decision == "BLOCK" && strings.Join(r.rules[:len(r.rules)-1], ",") == strings.Join(enf.rules, ",") &&
		len(r.taxonomy) > 0 && strings.Join(r.taxonomy, ",") == strings.Join(enf.taxonomy, ",")
}

func (r erRec) lowered() bool {
	return r.code == 0 && r.decision == "AUDIT" && r.original == "BLOCK" && !containsStr(r.rules, policy.EnforceRulesRuleID)
}

// erEnforcedMessage reports the block message a harness shows for a BLOCK the
// list kept (Gary, 2026-12-09): the rule's own block message, one line naming
// the rule and the enforce list, nothing about modes, and a way out that is
// `rule unenforce`, never `rule disable` (on a managed host: the
// organisation's policy enforces it).
func erEnforcedMessage(stderr, id string, managed bool) bool {
	line := "Rule " + id + " is on the enforce list (enforce_rules in the policy file)."
	// The "Rule:" line shows the rule, not the marker.
	if !strings.Contains(stderr, "Rule: "+id) || strings.Contains(stderr, "Rule: "+policy.EnforceRulesRuleID) || strings.Contains(stderr, ", "+policy.EnforceRulesRuleID) {
		return false
	}
	if !strings.Contains(stderr, "BLOCKED") || !strings.Contains(stderr, line) ||
		strings.Contains(stderr, "audit-only") || strings.Contains(stderr, "rule disable") {
		return false
	}
	if managed {
		return strings.Contains(stderr, "your organisation's policy enforces rule "+id) && !strings.Contains(stderr, "rule unenforce")
	}
	return strings.Contains(stderr, "agentshield rule unenforce "+id+"\n")
}

func erBash(cmd string) string { return ppPayload("Bash", map[string]interface{}{"command": cmd}) }

func erHeld() map[string]interface{} { return map[string]interface{}{"target": "held-1"} }

// The hook: POSIX lane, PowerShell lane, tool-call path.
func TestEnforceRules5302_Hook(t *testing.T) {
	driveRoot := `Remove-Item -Recurse -Force C:\`
	for _, c := range []struct {
		name    string
		payload string
		listed  string
	}{
		{"POSIX lane", erBash(erShellCmd), erShellRule},
		{"PowerShell lane", psCall(t, driveRoot), erPSRule},
		{"tool-call path", ppPayload(erTool, erHeld()), erBlock},
		{"tool-call path, mcp__ name (bare reading)", ppPayload("mcp__zz__"+erTool, erHeld()), erBlock},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := erHookRun(t, erHome(t, erOpts{}), c.payload); !got.lowered() {
				t.Fatalf("setup, no list: %+v; want exit 0, AUDIT with original BLOCK", got)
			}
			enf := erHookRun(t, erHome(t, erOpts{enforceMode: true}), c.payload)
			if got := erHookRun(t, erHome(t, erOpts{enforce: []string{c.listed}}), c.payload); !got.keptFor(c.listed) {
				t.Errorf("%s listed: %+v; want exit 2, BLOCK with %s first and the marker after", c.listed, got, c.listed)
			} else if !got.sameReceipt(enf) {
				t.Errorf("%s listed: receipt %v %v; enforce mode's %v %v", c.listed, got.rules, got.taxonomy, enf.rules, enf.taxonomy)
			} else if !erEnforcedMessage(got.stderr, c.listed, false) {
				t.Errorf("%s listed: block message:\n%s", c.listed, got.stderr)
			}
			if got := erHookRun(t, erHome(t, erOpts{enforce: []string{"zz5302-unrelated"}}), c.payload); !got.lowered() {
				t.Errorf("another rule listed: %+v; want exit 0, AUDIT with original BLOCK", got)
			}
		})
	}
	// Not kept by association: the AUDIT rule that records beside the
	// BLOCK rule on the same call is listed.
	if got := erHookRun(t, erHome(t, erOpts{enforce: []string{erAudit}}), ppPayload(erTool, erHeld())); !got.lowered() {
		t.Errorf("tool-call path, %s listed beside %s's BLOCK: %+v; want AUDIT with original BLOCK", erAudit, erBlock, got)
	}
}

// On a managed host the synced policy file's list is honoured by the hook's
// shell and tool-call paths and the proxy, as the pushed enforcement_mode in
// the same file is, while the same file's disable_rules is dropped there.
func TestEnforceRules5302_ManagedHostHonoursTheSyncedList(t *testing.T) {
	home := erHome(t, erOpts{managed: true, enforce: []string{erShellRule, erBlock}, disable: []string{erShellOther}})
	if got := erHookRun(t, home, erBash(erShellCmd)); !got.keptFor(erShellRule) {
		t.Errorf("managed, shell: %+v; want BLOCK kept for %s", got, erShellRule)
	} else if !erEnforcedMessage(got.stderr, erShellRule, true) {
		t.Errorf("managed, shell: block message:\n%s", got.stderr)
	}
	if got := erHookRun(t, home, erBash(erOtherCmd)); !got.lowered() || !containsStr(got.rules, erShellOther) {
		t.Errorf("managed, shell, the disabled rule: %+v; want it to fire (local disables are dropped) and be lowered by the pushed audit-only mode", got)
	}
	if got := erHookRun(t, home, ppPayload(erTool, erHeld())); !got.keptFor(erBlock) {
		t.Errorf("managed, tool call: %+v; want BLOCK kept for %s", got, erBlock)
	} else if !erEnforcedMessage(got.stderr, erBlock, true) {
		t.Errorf("managed, tool call: block message:\n%s", got.stderr)
	}
	if resp := runStdioProxy(t, home, dtToolsCall(erTool, erHeld())); dtServed(resp) {
		t.Errorf("managed, stdio proxy: served %s; want the listed rule's BLOCK kept", resp)
	}
	// Control: the same managed host with no list lowers all three.
	ctl := erHome(t, erOpts{managed: true})
	if got := erHookRun(t, ctl, erBash(erShellCmd)); !got.lowered() {
		t.Errorf("managed control, shell: %+v; want AUDIT with original BLOCK", got)
	}
	if resp := runStdioProxy(t, ctl, dtToolsCall(erTool, erHeld())); !dtServed(resp) {
		t.Errorf("managed control, stdio proxy: not served %s", resp)
	}
}

// Both MCP proxies.
func TestEnforceRules5302_Proxies(t *testing.T) {
	call := dtToolsCall(erTool, erHeld())
	for _, c := range []struct {
		name   string
		list   []string
		served bool
	}{
		{"no list", nil, true},
		{"rule listed", []string{erBlock}, false},
		{"another rule listed", []string{"zz5302-unrelated"}, true},
		{"the AUDIT rule beside it listed", []string{erAudit}, true},
	} {
		t.Run("stdio/"+c.name, func(t *testing.T) {
			home := erHome(t, erOpts{enforce: c.list})
			resp := runStdioProxy(t, home, call)
			if dtServed(resp) != c.served {
				t.Fatalf("served = %v; want %v. response: %s", dtServed(resp), c.served, resp)
			}
			ev := lastProxyAudit(t, home, erTool)
			rules := erStrings(ev["triggered_rules"])
			if c.served && (ev["decision"] != "AUDIT" || ev["original_decision"] != "BLOCK") {
				t.Errorf("record %v (original %v) %v; want AUDIT with original BLOCK", ev["decision"], ev["original_decision"], rules)
			}
			if !c.served && (ev["decision"] != "BLOCK" || ev["original_decision"] != nil || len(rules) < 2 || rules[0] != erBlock || rules[len(rules)-1] != policy.EnforceRulesRuleID) {
				t.Errorf("record %v (original %v) %v; want BLOCK with %s first and %s after", ev["decision"], ev["original_decision"], rules, erBlock, policy.EnforceRulesRuleID)
			}
			if !c.served {
				// The receipt is enforce mode's: same taxonomy, and the agent
				// sees the rule's own message, then the enforce-list line.
				enfHome := erHome(t, erOpts{enforceMode: true})
				if r := runStdioProxy(t, enfHome, call); dtServed(r) {
					t.Fatalf("oracle: enforce mode served %s", r)
				}
				want := lastProxyAudit(t, enfHome, erTool)
				if strings.Join(erStrings(ev["taxonomy"]), ",") != strings.Join(erStrings(want["taxonomy"]), ",") || len(erStrings(ev["taxonomy"])) == 0 {
					t.Errorf("taxonomy %v; enforce mode's %v", ev["taxonomy"], want["taxonomy"])
				}
				if !strings.Contains(resp, "zz5302: a held target") || !strings.Contains(resp, "is on the enforce list") {
					t.Errorf("block response %s; want the rule's message and the enforce-list line", resp)
				}
			}
		})
		t.Run("http/"+c.name, func(t *testing.T) {
			if out, reached := runHTTPProxyOnce(t, erHome(t, erOpts{enforce: c.list}), call); reached != c.served {
				t.Errorf("reached upstream = %v; want %v. response: %s", reached, c.served, out)
			}
		})
	}
}

// `agentshield check` (the configured mode) and `agentshield mcp-eval`
// (--mode audit-only).
func TestEnforceRules5302_CheckAndMCPEval(t *testing.T) {
	check := func(home, cmd string) (int, policy.EvalResult) {
		inv := invokeAgentshield(t, home, []string{"agentshield", "check", "--format", "json", "--shell", cmd}, stdinDevNull, "")
		var r policy.EvalResult
		if err := json.Unmarshal([]byte(inv.stdout), &r); err != nil {
			t.Fatalf("check output: %v\n%s\nstderr: %s", err, inv.stdout, inv.stderr)
		}
		return inv.code, r
	}
	// kept: the listed rule first, the marker last, the receipt enforce
	// mode's (rules without the marker, and taxonomy).
	kept := func(rules, reasons, tax, enfRules, enfTax []string, id string) bool {
		n, m := len(rules), len(reasons)
		return n > 1 && rules[0] == id && rules[n-1] == policy.EnforceRulesRuleID && m > 1 && reasons[m-1] == policy.EnforceRulesKeptReason([]string{id}) &&
			strings.Join(rules[:n-1], ",") == strings.Join(enfRules, ",") && len(tax) > 0 && strings.Join(tax, ",") == strings.Join(enfTax, ",")
	}
	if code, r := check(erHome(t, erOpts{}), erShellCmd); code != 0 || r.Decision != policy.DecisionAudit {
		t.Fatalf("setup, check without a list: exit %d %+v; want AUDIT (audit-only)", code, r)
	}
	_, enfShell := check(erHome(t, erOpts{enforceMode: true}), erShellCmd)
	home := erHome(t, erOpts{enforce: []string{erShellRule, erBlock}})
	if code, r := check(home, erShellCmd); code != 2 || r.Decision != policy.DecisionBlock || r.OriginalDecision != "" ||
		!kept(r.TriggeredRules, r.Reasons, r.TaxonomyRefs, enfShell.TriggeredRules, enfShell.TaxonomyRefs, erShellRule) {
		t.Errorf("check, listed: exit %d %+v; want BLOCK with %s first, enforce mode's receipt %v %v", code, r, erShellRule, enfShell.TriggeredRules, enfShell.TaxonomyRefs)
	}
	if code, r := check(home, erOtherCmd); code != 0 || r.Decision != policy.DecisionAudit {
		t.Errorf("check, unlisted: exit %d %+v; want AUDIT", code, r)
	}

	eval := func(home string, modeArgs ...string) (int, mcp.MCPEvalResult) {
		enc, _ := json.Marshal(erHeld())
		argv := append(append([]string{"agentshield", "mcp-eval"}, modeArgs...), "--tool", erTool, "--json", string(enc), "--format", "json")
		inv := invokeAgentshield(t, home, argv, stdinDevNull, "")
		var r mcp.MCPEvalResult
		if err := json.Unmarshal([]byte(inv.stdout), &r); err != nil {
			t.Fatalf("mcp-eval output: %v\n%s\nstderr: %s", err, inv.stdout, inv.stderr)
		}
		return inv.code, r
	}
	auditOnly := []string{"--mode", "audit-only"}
	if code, r := eval(erHome(t, erOpts{}), auditOnly...); code != 0 || r.Decision != policy.DecisionAudit || r.OriginalDecision != policy.DecisionBlock {
		t.Fatalf("setup, mcp-eval without a list: exit %d %+v; want AUDIT with original BLOCK", code, r)
	}
	_, enfTool := eval(home) // no --mode: enforce
	if code, r := eval(home, auditOnly...); code != 2 || r.Decision != policy.DecisionBlock || r.OriginalDecision != "" ||
		!kept(r.TriggeredRules, r.Reasons, r.AllTaxonomyRefs(), enfTool.TriggeredRules, enfTool.AllTaxonomyRefs(), erBlock) {
		t.Errorf("mcp-eval, listed: exit %d %+v; want BLOCK with %s first, enforce mode's receipt %v %v", code, r, erBlock, enfTool.TriggeredRules, enfTool.AllTaxonomyRefs())
	}
	if code, r := eval(erHome(t, erOpts{enforce: []string{erAudit}}), auditOnly...); code != 0 || r.Decision != policy.DecisionAudit {
		t.Errorf("mcp-eval, the AUDIT rule beside it listed: exit %d %+v; want AUDIT", code, r)
	}
}

// `agentshield rule enforce/unenforce` write the list the surfaces read, and
// `rule list` shows it; a managed host refuses both.
func TestEnforceRules5302_RuleCommands(t *testing.T) {
	home := erHome(t, erOpts{})
	run := func(args ...string) invocation {
		return invokeAgentshield(t, home, append([]string{"agentshield", "rule"}, args...), stdinDevNull, "")
	}
	if inv := run("enforce", erShellRule); inv.code != 0 || !strings.Contains(inv.stdout, "enforced rule") || strings.Contains(inv.stderr, "enforce_rules lists") {
		t.Fatalf("rule enforce: exit %d\n%s%s", inv.code, inv.stdout, inv.stderr)
	}
	if inv := run("enforce", erShellRule); inv.code != 0 || !strings.Contains(inv.stdout, "already enforced") {
		t.Errorf("rule enforce twice: exit %d\n%s", inv.code, inv.stdout)
	}
	pol := readPolicyFile(t, filepath.Join(home, ".agentshield", "policy.yaml"))
	if len(pol.EnforceRules) != 1 || pol.EnforceRules[0] != erShellRule || len(pol.Rules) != 2 {
		t.Fatalf("policy.yaml after rule enforce: enforce_rules %v, %d rules; want [%s] and the two rules kept", pol.EnforceRules, len(pol.Rules), erShellRule)
	}
	if inv := run("list"); !strings.Contains(inv.stdout, "enforce_rules") || !strings.Contains(inv.stdout, "  "+erShellRule) {
		t.Errorf("rule list:\n%s; want the enforced rule shown", inv.stdout)
	}
	// What the command wrote is what the hook reads.
	if got := erHookRun(t, home, erBash(erShellCmd)); !got.keptFor(erShellRule) {
		t.Errorf("hook after rule enforce: %+v; want BLOCK kept", got)
	}
	if inv := run("unenforce", erShellRule); inv.code != 0 || !strings.Contains(inv.stdout, "unenforced rule") {
		t.Fatalf("rule unenforce: exit %d\n%s%s", inv.code, inv.stdout, inv.stderr)
	}
	if inv := run("unenforce", erShellRule); inv.code != 0 || !strings.Contains(inv.stdout, "was not enforced") {
		t.Errorf("rule unenforce twice: exit %d\n%s", inv.code, inv.stdout)
	}
	if pol := readPolicyFile(t, filepath.Join(home, ".agentshield", "policy.yaml")); len(pol.EnforceRules) != 0 {
		t.Errorf("policy.yaml after rule unenforce: enforce_rules %v; want none", pol.EnforceRules)
	}
	if got := erHookRun(t, home, erBash(erShellCmd)); !got.lowered() {
		t.Errorf("hook after rule unenforce: %+v; want AUDIT with original BLOCK", got)
	}

	// A rule that never blocks, and an id nothing has: the command says the
	// entry keeps nothing. A BLOCK rule above got no note.
	for id, want := range map[string]string{"ts-audit-script-record": "never blocks", "ts-zz5302-no-such-rule": "no loaded shell rule"} {
		if inv := run("enforce", id); inv.code != 0 || !strings.Contains(inv.stderr, id) || !strings.Contains(inv.stderr, want) {
			t.Errorf("rule enforce %s: exit %d, stderr %q; want a note with %q", id, inv.code, inv.stderr, want)
		}
	}

	managed := erHome(t, erOpts{managed: true, enforce: []string{erBlock}})
	before, err := os.ReadFile(filepath.Join(managed, ".agentshield", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"enforce", "unenforce"} {
		inv := invokeAgentshield(t, managed, []string{"agentshield", "rule", op, erShellRule}, stdinDevNull, "")
		if inv.code == 0 || !strings.Contains(inv.stderr, "managed") {
			t.Errorf("managed, rule %s: exit %d\n%s%s; want refused", op, inv.code, inv.stdout, inv.stderr)
		}
	}
	if after, _ := os.ReadFile(filepath.Join(managed, ".agentshield", "policy.yaml")); string(after) != string(before) {
		t.Errorf("managed: policy.yaml changed after refused commands:\n%s", after)
	}
}
