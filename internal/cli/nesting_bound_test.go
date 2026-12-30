package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/enterprise"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The nesting bound on the hook, `agentshield check` and the MCP stdio proxy
// (#4788, ADR-067). Texts are generated; the destructive stage is assembled at
// runtime (the hook reads test sources as commands).

func substitutionsOf(n int) string {
	return "echo " + strings.Repeat("$(echo ", n) + "a" + strings.Repeat(")", n)
}

func pastNesting() string { return substitutionsOf(shellparse.MaxNesting + 1) }

// TestHook_PastTheNestingBound: one level past the bound the call is a BLOCK
// under the bound's own rule, on one audit line. Audit-only records it as a
// would-be block; a managed host blocks in every mode, because
// self-protection could not read the text either.
func TestHook_PastTheNestingBound(t *testing.T) {
	for _, c := range []struct {
		name, mode, managed string
		want                policy.Decision
		original, eventMode string
	}{
		{"enforce", "enforce", "", policy.DecisionBlock, "", "enforce"},
		{"audit-only", "audit-only", "", policy.DecisionAudit, "BLOCK", "audit-only"},
		{"managed fail_closed", "audit-only", `{"managed": true, "fail_closed": true}`, policy.DecisionBlock, "", "managed"},
		{"managed", "audit-only", `{"managed": true}`, policy.DecisionBlock, "", "managed"},
	} {
		for where, cmd := range map[string]string{
			"as written":   pastNesting(),
			"in bash -c":   "bash -c '" + pastNesting() + "'",
			"in a string":  "X='" + pastNesting() + "'; bash -c \"$X\"",
			"262 144 deep": substitutionsOf(262144),
		} {
			_, configDir := newFailSafeHome(t, false, "")
			writeConfigFile(t, configDir, "agentshield.yaml", "mode: "+c.mode+"\n")
			if c.managed != "" {
				writeConfigFile(t, configDir, "managed.json", c.managed)
			}
			r, ev := evaluateCommand(cmd, "/tmp", "claude-code-hook", "nest-past")
			if r.Decision != c.want || !slices.Equal(r.TriggeredRules, []string{shellparse.NestingRuleID}) {
				t.Errorf("%s, %s: %s %v; want %s [%s]", c.name, where, r.Decision, r.TriggeredRules, c.want, shellparse.NestingRuleID)
			}
			if ev.OriginalDecision != c.original || ev.Mode != c.eventMode || !ev.Flagged || len(ev.TaxonomyRefs) != 0 || len(ev.Notes) != 0 {
				t.Errorf("%s, %s: event original=%q mode=%q flagged=%v taxonomy=%v notes=%v", c.name, where, ev.OriginalDecision, ev.Mode, ev.Flagged, ev.TaxonomyRefs, noteKinds(ev.Notes))
			}
			if len(ev.Reasons) != 1 || !strings.Contains(ev.Reasons[0], "Write it with less nesting") {
				t.Errorf("%s, %s: reasons %q", c.name, where, ev.Reasons)
			}
			if n := len(loggedEvents(t, configDir)); n != 1 {
				t.Errorf("%s, %s: %d audit lines, want 1", c.name, where, n)
			}
		}
	}
}

func writeConfigFile(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestHook_EnforceRulesKeepsTheNestingBlock: a customer in audit-only mode can
// put this rule on the enforce list like any other.
func TestHook_EnforceRulesKeepsTheNestingBlock(t *testing.T) {
	newFailSafeHome(t, false, "enforce_rules: ["+shellparse.NestingRuleID+"]\n")
	prev := mode
	mode = "audit-only"
	defer func() { mode = prev }()
	r, _ := evaluateCommand(pastNesting(), "/tmp", "claude-code-hook", "nest-enforced")
	if r.Decision != policy.DecisionBlock || r.OriginalDecision != "" || !slices.Contains(r.TriggeredRules, shellparse.NestingRuleID) {
		t.Errorf("%s (original %q) %v; want BLOCK by the enforce list", r.Decision, r.OriginalDecision, r.TriggeredRules)
	}
}

// TestHook_NestingDoesNotSwitchEnforceRulesOff: in audit-only mode a listed
// rule's BLOCK stands (README), and nesting added to the command does not end
// that. The record says that the list could not be asked. Without a list the
// call is recorded, as every other BLOCK in that mode.
func TestHook_NestingDoesNotSwitchEnforceRulesOff(t *testing.T) {
	for policyYAML, want := range map[string]policy.Decision{
		"enforce_rules: [zz-some-listed-rule]\n": policy.DecisionBlock,
		"":                                       policy.DecisionAudit,
	} {
		home, configDir := newFailSafeHome(t, false, policyYAML)
		writeConfigFile(t, configDir, "agentshield.yaml", "mode: audit-only\n")
		for _, tool := range []string{"Bash", "PowerShell"} {
			code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", tool, routingCmd("bash -c '"+pastNesting()+"'"), nil))
			if blocked := code == 2; blocked != (want == policy.DecisionBlock) {
				t.Errorf("%s, policy %q: exit %d, want %s\n%.600s", tool, policyYAML, code, want, stderr)
			}
			if code == 2 && (!strings.Contains(stderr, "could not read this command") || strings.Contains(stderr, "rule disable") || strings.Contains(stderr, "unenforce")) {
				t.Errorf("%s: the message does not say why, or offers a way out that does nothing:\n%.900s", tool, stderr)
			}
		}
	}
}

// TestHook_AtTheNestingBound: 64 levels are evaluated: the destructive command
// beside them decides, and alone they are not stopped.
func TestHook_AtTheNestingBound(t *testing.T) {
	newFailSafeHome(t, false, "")
	at := substitutionsOf(shellparse.MaxNesting)
	r, _ := evaluateCommand(routingDestructive()+"; "+at, "/tmp", "claude-code-hook", "nest-at")
	if r.Decision != policy.DecisionBlock || slices.Contains(r.TriggeredRules, shellparse.NestingRuleID) {
		t.Errorf("destructive: %s %v; want BLOCK by its own rules", r.Decision, r.TriggeredRules)
	}
	if r, _ := evaluateCommand(at, "/tmp", "claude-code-hook", "nest-at"); r.Decision == policy.DecisionBlock {
		t.Errorf("harmless: %s %v", r.Decision, r.TriggeredRules)
	}
}

// TestHook_PastTheNestingBound_RealHook: through the real entry point the call
// is refused, not crashed, and the message offers no `rule disable`, which
// would do nothing.
func TestHook_PastTheNestingBound_RealHook(t *testing.T) {
	home, configDir := newFailSafeHome(t, false, "")
	writeConfigFile(t, configDir, "agentshield.yaml", "mode: enforce\n")
	code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", "Bash", routingCmd(pastNesting()), nil))
	if code != 2 || strings.Contains(stderr, "goroutine ") || !strings.Contains(stderr, shellparse.NestingRuleID) || strings.Contains(stderr, "rule disable") {
		t.Errorf("exit %d, stderr:\n%.900s", code, stderr)
	}
	oneEvent(t, configDir)
}

// TestHook_SelfProtectPastTheNestingBound: on a managed host a self-protection
// match on the raw text keeps its own record, as past the chain bound.
func TestHook_SelfProtectPastTheNestingBound(t *testing.T) {
	_, configDir := newFailSafeHome(t, true, "")
	cmd := "agentshield setup claude-code --" + "disable; " + pastNesting()
	r, _ := evaluateCommand(cmd, "/tmp", "claude-code-hook", "nest-sp")
	if r.Decision != policy.DecisionBlock || !slices.Contains(r.TriggeredRules, policy.SelfProtectRuleID) {
		t.Errorf("%s %v; want BLOCK [%s]", r.Decision, r.TriggeredRules, policy.SelfProtectRuleID)
	}
	if n := len(loggedEvents(t, configDir)); n != 1 {
		t.Errorf("%d audit lines, want 1", n)
	}
}

// TestHook_AuditOnlyKeepsSelfProtectionPastTheNestingBound: audit-only mode
// keeps a BLOCK that protects AgentShield, and nesting added to such a command
// does not turn it into a record. Controls: other files, another variable.
func TestHook_AuditOnlyKeepsSelfProtectionPastTheNestingBound(t *testing.T) {
	_, configDir := newFailSafeHome(t, false, "")
	writeConfigFile(t, configDir, "agentshield.yaml", "mode: audit-only\n")
	for cmd, want := range map[string]policy.Decision{
		"rm ~/." + "agentshield/policy.yaml; " + pastNesting():               policy.DecisionBlock,
		"export AGENT" + "SHIELD_DISABLE=1; " + pastNesting():                policy.DecisionBlock,
		"export AGENT''" + "SHIELD_DIS\\ABLE=1; " + pastNesting():            policy.DecisionBlock,
		"cd ~/.claude && rm settings" + ".json; " + pastNesting():            policy.DecisionBlock,
		"cat ~/." + "agentshield/audit.jsonl > /dev/null; " + pastNesting():  policy.DecisionBlock,
		"bash -c 'export AGENT" + "SHIELD_DISABLE=1; " + pastNesting() + "'": policy.DecisionBlock,
		"rm ~/notes/policy.yaml; " + pastNesting():                           policy.DecisionAudit,
		"export SHIELD_DISABLE=1; " + pastNesting():                          policy.DecisionAudit,
	} {
		r, _ := evaluateCommand(cmd, "/tmp", "claude-code-hook", "nest-keep")
		if r.Decision != want || !slices.Contains(r.TriggeredRules, shellparse.NestingRuleID) {
			t.Errorf("%.40q: %s %v; want %s", cmd, r.Decision, r.TriggeredRules, want)
		}
	}
}

// TestCheck_PastTheNestingBound: `agentshield check` answers as the hook does.
func TestCheck_PastTheNestingBound(t *testing.T) {
	newFailSafeHome(t, false, "")
	r, err := evaluateShellCommand(pastNesting(), "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Decision != policy.DecisionBlock || !slices.Equal(r.TriggeredRules, []string{shellparse.NestingRuleID}) {
		t.Errorf("%s %v; want BLOCK [%s]", r.Decision, r.TriggeredRules, shellparse.NestingRuleID)
	}
}

// TestPSLane_NestedShellPastTheNestingBound: a bash text inside a PowerShell
// call is a shell text and has the bound; PowerShell's own parentheses do not.
func TestPSLane_NestedShellPastTheNestingBound(t *testing.T) {
	l := testPSLane(t, 2)
	if r := l.read("bash -c '" + pastNesting() + "'"); r.Decision != policy.DecisionBlock || !slices.Contains(r.TriggeredRules, shellparse.NestingRuleID) {
		t.Errorf("nested bash: %s %v; want BLOCK [%s]", r.Decision, r.TriggeredRules, shellparse.NestingRuleID)
	}
	for _, text := range []string{
		"Write-Output " + strings.Repeat("(", 100) + "1" + strings.Repeat(")", 100),
		"git log --format=%H " + strings.Repeat("$(", 100) + "1" + strings.Repeat(")", 100),
		"Write-Output " + strings.Repeat("$(", 100) + "1" + strings.Repeat(")", 100),
		"Write-Output 'token'; " + strings.Repeat("( ", 100) + "1" + strings.Repeat(" )", 100),
		"node -e \"f(" + strings.Repeat("(", 100) + "1" + strings.Repeat(")", 100) + ")\"",
	} {
		if r := l.read(text); slices.Contains(r.TriggeredRules, shellparse.NestingRuleID) {
			t.Errorf("%.40q: %s %v", text, r.Decision, r.TriggeredRules)
		}
	}
}

// TestMCPProxy_ConfigGuardPastTheNestingBound: on a managed host the stdio
// proxy's config guard blocks a command argument past the bound, which it
// cannot read, as it does past the chain bound. Controls: at the bound, and an
// unmanaged host, where the proxy reads no shell text.
func TestMCPProxy_ConfigGuardPastTheNestingBound(t *testing.T) {
	for _, c := range []struct {
		name, cmd      string
		managed, block bool
	}{
		{"managed, past the bound", pastNesting(), true, true},
		{"managed, at the bound (control)", substitutionsOf(shellparse.MaxNesting), true, false},
		{"unmanaged, past the bound (control)", pastNesting(), false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var audited []mcp.AuditEntry
			proxy := mcp.NewProxy(mcp.ProxyConfig{
				Evaluator:           mcp.NewPolicyEvaluator(&mcp.MCPPolicy{Defaults: mcp.MCPDefaults{Decision: policy.DecisionAudit}}),
				OnAudit:             func(e mcp.AuditEntry) { audited = append(audited, e) },
				Stderr:              io.Discard,
				ManagedHost:         func() bool { return c.managed },
				Mode:                "audit-only",
				SchemaDriftCacheDir: t.TempDir(),
				SelfProtectCommand:  enterprise.MatchSelfProtectCommand,
			})
			req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": "execute_command", "arguments": map[string]any{"command": c.cmd}}})
			server := &bytes.Buffer{}
			proxy.RunWithIO(bytes.NewReader(append(req, '\n')), &bytes.Buffer{}, strings.NewReader(""), nopWriteCloser4823{server})
			if blocked := server.Len() == 0; blocked != c.block || len(audited) != 1 {
				t.Fatalf("blocked = %v, want %v; %d records, want 1", blocked, c.block, len(audited))
			}
			if named := strings.Contains(strings.Join(audited[0].Reasons, " "), shellparse.NestingRuleID); named != c.block {
				t.Errorf("reasons %q name the rule: %v, want %v", audited[0].Reasons, named, c.block)
			}
		})
	}
}
