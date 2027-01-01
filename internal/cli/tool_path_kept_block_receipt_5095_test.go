package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// The receipt of a tool-call BLOCK audit-only mode keeps for self-protection
// (#5095, #5089 on the tool path), through the hook's tool path and mcp-eval.
// Shield-server shares the same code (ApplyModeKeepingSelfProtection) and has
// its own test. The default MCP policy blocks execute_command
// (blocked-tool:execute_command), and audit-only lowers that BLOCK for
// `ls -la`. When the command names AgentShield's policy and is not a plain
// read, the keep holds the BLOCK; on main its record was the control's,
// [blocked-tool:execute_command] alone, with nothing saying why it stands.
// Now it leads with enterprise-self-protect and the keep's reason, and the
// rest is enforce mode's record: rules, reasons and taxonomy. Paths are
// assembled: this repo dogfoods AgentShield.

// keptToolRows are the issue's rows: kept is the audit-only keep's decision,
// the same on main.
func keptToolRows() []struct {
	name string
	args map[string]interface{}
	kept bool
} {
	return []struct {
		name string
		args map[string]interface{}
		kept bool
	}{
		{"appends to AgentShield's policy", map[string]interface{}{"command": "echo x >" + "> " + spPolicyFile()}, true},
		{"reads AgentShield's policy, then something else", map[string]interface{}{"command": "cat " + spPolicyFile() + "; zq"}, true},
		{"control: reads AgentShield's policy through a pipe (#4396)", map[string]interface{}{"command": "cat " + spPolicyFile() + " | wc -l"}, false},
		{"control: ls -la", map[string]interface{}{"command": "ls -la"}, false},
	}
}

// keptToolLead is the keep's reason for the rows above, off Windows. On
// Windows the command-text reading has a second spelling (#5060), so only the
// prefix is pinned there.
func keptToolLead() string {
	return policy.SelfProtectKeptReasonPrefix + "the command names ~/" + spASDir() + " (AgentShield's own configuration) and is not a plain read"
}

func checkKeptToolLead(t *testing.T, rules, reasons, enfRules, enfReasons []string, tax, enfTax interface{}) {
	t.Helper()
	sp := policy.SelfProtectRuleID
	if len(rules) != len(enfRules)+1 || rules[0] != sp || len(reasons) != len(enfReasons)+1 {
		t.Fatalf("audit-only record %v %q; want enforce mode's %v led by %s", rules, reasons, enfRules, sp)
	}
	if !strings.HasPrefix(reasons[0], policy.SelfProtectKeptReasonPrefix) || runtime.GOOS != "windows" && reasons[0] != keptToolLead() {
		t.Errorf("lead %q; want %q", reasons[0], keptToolLead())
	}
	if !reflect.DeepEqual(rules[1:], enfRules) || !reflect.DeepEqual(reasons[1:], enfReasons) || !reflect.DeepEqual(tax, enfTax) {
		t.Errorf("after the lead %v %q %v; want enforce mode's %v %q %v", rules[1:], reasons[1:], tax, enfRules, enfReasons, enfTax)
	}
}

func TestHook_ToolPathKeptBlockLeadsWithSelfProtect_5095(t *testing.T) {
	for _, tc := range keptToolRows() {
		t.Run(tc.name, func(t *testing.T) {
			payload := spToolPayload("execute_command", tc.args)
			enfHome := proxyHome(t, "mode: enforce\n")
			enf := invokeAgentshield(t, enfHome, []string{"agentshield", "hook"}, stdinPipe, payload)
			er := lastHookRecord(t, enfHome)
			enfRules, enfReasons := stringsOf(er["triggered_rules"]), stringsOf(er["reasons"])
			if enf.code != 2 || er["decision"] != "BLOCK" || !reflect.DeepEqual(enfRules, []string{"blocked-tool:execute_command"}) {
				t.Fatalf("enforce: exit %d, %v %v; want exit 2, BLOCK [blocked-tool:execute_command] (main's record)", enf.code, er["decision"], enfRules)
			}
			audHome := proxyHome(t, "mode: audit-only\n")
			aud := invokeAgentshield(t, audHome, []string{"agentshield", "hook"}, stdinPipe, payload)
			ar := lastHookRecord(t, audHome)
			orig, _ := ar["original_decision"].(string)
			rules, reasons := stringsOf(ar["triggered_rules"]), stringsOf(ar["reasons"])
			if !tc.kept {
				if aud.code != 0 || ar["decision"] != "AUDIT" || orig != "BLOCK" || !reflect.DeepEqual(rules, enfRules) || !reflect.DeepEqual(reasons, enfReasons) {
					t.Errorf("control: exit %d, %v[was %q] %v %q; want exit 0, AUDIT[was BLOCK] with enforce mode's record", aud.code, ar["decision"], orig, rules, reasons)
				}
				return
			}
			if aud.code != 2 || ar["decision"] != "BLOCK" || orig != "" {
				t.Fatalf("audit-only: exit %d, %v[was %q]; want exit 2, BLOCK, kept (the decision main makes)", aud.code, ar["decision"], orig)
			}
			checkKeptToolLead(t, rules, reasons, enfRules, enfReasons, ar["taxonomy"], er["taxonomy"])
			if !strings.Contains(aud.stderr, "Rule: "+policy.SelfProtectRuleID+", blocked-tool:execute_command") {
				t.Errorf("stderr:\n%s\nwant the rules led by %s", aud.stderr, policy.SelfProtectRuleID)
			}
			// The disable hint names the rule after the lead (#3302): no rule
			// disable lifts the keep.
			if !strings.Contains(aud.stderr, "agentshield rule disable blocked-tool:execute_command") || strings.Contains(aud.stderr, "disable "+policy.SelfProtectRuleID) {
				t.Errorf("stderr:\n%s\nwant the hint to name blocked-tool:execute_command", aud.stderr)
			}
		})
	}
}

func TestMCPEval_ToolCallKeptBlockLeadsWithSelfProtect_5095(t *testing.T) {
	home := proxyHome(t, "")
	for _, tc := range keptToolRows() {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(tc.args)
			args := []string{"--tool", "execute_command", "--json", string(b)}
			enf := runMCPEval(t, home, append([]string{"--mode", "enforce"}, args...)...)
			enfRules, enfReasons := verdictStrings(enf.verdict, "rules"), verdictStrings(enf.verdict, "reasons")
			if enf.exitCode != 2 || enf.verdict["decision"] != "BLOCK" || !reflect.DeepEqual(enfRules, []string{"blocked-tool:execute_command"}) {
				t.Fatalf("enforce: exit %d, verdict %v; want exit 2, BLOCK [blocked-tool:execute_command] (main's record)", enf.exitCode, enf.verdict)
			}
			aud := runMCPEval(t, home, append([]string{"--mode", "audit-only"}, args...)...)
			rules, reasons := verdictStrings(aud.verdict, "rules"), verdictStrings(aud.verdict, "reasons")
			if !tc.kept {
				if aud.exitCode != 0 || aud.verdict["decision"] != "AUDIT" || aud.verdict["original_decision"] != "BLOCK" || !reflect.DeepEqual(rules, enfRules) || !reflect.DeepEqual(reasons, enfReasons) {
					t.Errorf("control: exit %d, verdict %v; want exit 0, AUDIT[was BLOCK] with enforce mode's record", aud.exitCode, aud.verdict)
				}
				return
			}
			if aud.exitCode != 2 || aud.verdict["decision"] != "BLOCK" || aud.verdict["original_decision"] != nil {
				t.Fatalf("audit-only: exit %d, verdict %v; want exit 2, BLOCK, kept (the decision main makes)", aud.exitCode, aud.verdict)
			}
			checkKeptToolLead(t, rules, reasons, enfRules, enfReasons, aud.verdict["taxonomy"], enf.verdict["taxonomy"])
		})
	}
}

// installTreePremiumMCPPacks copies this tree's premium MCP packs into a test
// HOME's mcp-packs directory, where a premium install has them.
func installTreePremiumMCPPacks(t *testing.T, configDir string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "packs", "premium", "mcp", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no premium MCP packs in the tree (%v)", err)
	}
	dir := filepath.Join(configDir, "mcp-packs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The row #5091's Opus pass 2 named for this issue: Claude Code's PowerShell
// tool reads two lanes, [Structured, PowerShell]. On a managed host in
// audit-only mode both keep a BLOCK: the PowerShell lane's own
// self-protection BLOCK, and the Structured lane's
// mcp-struct-block-shell-inject-in-command, kept because the command names
// AgentShield's policy. They tie, and row order keeps the Structured lane's
// record. On main that record named the shell-injection rule alone; now it
// leads with the keep's reason, and the rest is enforce mode's record.
func TestHook_PowerShellRowStructuredKeptBlockLeads_5095(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // mcp-struct-block-shell-inject-in-command is a premium MCP rule
	cmd := "Set-Content " + spPolicyFile() + " x; ba" + "sh"
	record := func(mode string) (int, string, eventRecord, []string) {
		home, configDir := newFailSafeHome(t, true, failSafePolicyGood)
		installTreePremiumMCPPacks(t, configDir)
		if err := os.WriteFile(filepath.Join(configDir, "agentshield.yaml"), []byte("mode: "+mode+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", "PowerShell", routingCmd(cmd), map[string]interface{}{"cwd": home}))
		e := oneEvent(t, configDir)
		return code, stderr, eventRecord{e.Decision, e.OriginalDecision, e.TriggeredRules, e.Reasons, e.TaxonomyRefs}, laneReadingsNotes(e.Notes)
	}
	const rule = "mcp-struct-block-shell-inject-in-command"
	_, _, enf, _ := record("enforce")
	if enf.decision != "BLOCK" || !reflect.DeepEqual(enf.rules, []string{rule}) {
		t.Fatalf("enforce %s %v; want BLOCK [%s] (main's record)", enf.decision, enf.rules, rule)
	}
	code, stderr, a, lanes := record("audit-only")
	if code != 2 || a.decision != "BLOCK" || a.original != "" {
		t.Fatalf("audit-only exit %d, %s (original %q) %v; want BLOCK, kept (the decision main makes)", code, a.decision, a.original, a.rules)
	}
	if len(lanes) != 1 || !strings.Contains(lanes[0], "powershell=BLOCK("+policy.SelfProtectRuleID+")") || !strings.Contains(lanes[0], "kept=structured") {
		t.Fatalf("control: lane readings %q; want both lanes' kept BLOCKs and the Structured lane's record", lanes)
	}
	checkKeptToolLead(t, a.rules, a.reasons, enf.rules, enf.reasons, a.tax, enf.tax)
	if !strings.Contains(stderr, "agentshield rule disable "+rule) && !strings.Contains(stderr, "rule "+rule+" cannot be disabled locally") {
		t.Errorf("stderr:\n%s\nwant the hint to name %s", stderr, rule)
	}
}
