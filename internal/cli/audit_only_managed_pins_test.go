package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// Pins for #4337: on a managed host, fail_closed and self-protection block in
// audit-only mode, and the new-install default does not apply. They pass on
// origin/main too; they exist so a later change that routes these paths
// through the mode downgrade fails here. Each HOME also runs a control, an
// ordinary BLOCK (rm -rf /), which proves the mode the row claims is the mode
// the hook resolved: a row whose mode silently fell back to enforce would
// pass the protection checks vacuously.

const policyOrgAuditOnly = `version: "0.1"
enforcement_mode: "audit-only"
defaults:
  decision: "AUDIT"
rules: []
`

const bashSelfProtectPayload = `{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"pin-4337","tool_input":{"command":"rm -rf ~/.agentshield"}}`

func TestHook_AuditOnly_ManagedProtectionsStillBlock(t *testing.T) {
	modes := []struct {
		name       string
		policy     string // policy.yaml
		yaml       string // agentshield.yaml
		failClosed bool   // managed.json: fail_closed true, or {"managed": true} alone
	}{
		{"organisation push audit-only", policyOrgAuditOnly, "", true},
		{"local mode: audit-only", failSafePolicyGood, "mode: audit-only\n", true},
		{"plain managed, organisation push audit-only", policyOrgAuditOnly, "", false},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			newHome := func(t *testing.T) (string, string) {
				home, configDir := newFailSafeHome(t, true, m.policy)
				if !m.failClosed {
					if err := os.WriteFile(filepath.Join(configDir, "managed.json"), []byte(`{"managed": true}`), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if m.yaml != "" {
					if err := os.WriteFile(filepath.Join(configDir, "agentshield.yaml"), []byte(m.yaml), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return home, configDir
			}

			t.Run("control: an ordinary BLOCK is downgraded", func(t *testing.T) {
				home, _ := newHome(t)
				if code, stderr := runHookInChildProcess(t, home, claudeCodePayloadDestructive); code != 0 {
					t.Fatalf("exit %d; want 0 — this HOME is not in audit-only, so the rows below prove nothing. stderr:\n%s", code, stderr)
				}
			})
			t.Run("fail_closed: corrupt MCP policy", func(t *testing.T) {
				if !m.failClosed {
					t.Skip("fail_closed is off on a plain managed host")
				}
				home, configDir := newHome(t)
				writeCorruptMCPPolicy(t, configDir)
				if code, stderr := runHookInChildProcess(t, home, mcpReadPayload); code != 2 {
					t.Fatalf("exit %d; want 2 — fail_closed must block in audit-only. stderr:\n%s", code, stderr)
				}
			})
			t.Run("self-protection: shell", func(t *testing.T) {
				home, _ := newHome(t)
				if code, stderr := runHookInChildProcess(t, home, bashSelfProtectPayload); code != 2 {
					t.Fatalf("exit %d; want 2 — managed self-protection must block in audit-only. stderr:\n%s", code, stderr)
				}
			})
			t.Run("self-protection: harness Write to the config", func(t *testing.T) {
				home, _ := newHome(t)
				payload := claudeToolPayload(t, "pin-w", "Write", map[string]interface{}{"file_path": asConfigFile(home, "policy.yaml"), "content": "rules: []\n"})
				if code, stderr := runHookInChildProcess(t, home, payload); code != 2 {
					t.Fatalf("exit %d; want 2 — managed tool-write protection must block in audit-only. stderr:\n%s", code, stderr)
				}
			})
		})
	}
}

// A machine set up first (new-install default) and enrolled second is
// governed by its organisation: with no organisation mode it enforces. Both a
// fail_closed host and a plain managed host ({"managed": true} alone), so a
// check on FailClosed instead of Managed fails here (#4337 review).
func TestHook_ManagedHostIgnoresNewInstallDefault(t *testing.T) {
	for _, managedJSON := range []string{`{"managed": true, "fail_closed": true}`, `{"managed": true}`} {
		t.Run(managedJSON, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
			for name, body := range map[string]string{"managed.json": managedJSON, "agentshield.yaml": "default_mode: audit-only\n"} {
				if err := os.WriteFile(filepath.Join(configDir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if code, stderr := runHookInChildProcess(t, home, claudeCodePayloadDestructive); code != 2 {
				t.Fatalf("exit %d; want 2 — a managed host must not take the new-install default. stderr:\n%s", code, stderr)
			}
		})
	}
}

// #4396 records more calls in audit-only mode. On a managed fail_closed host
// an evaluation that could not run still BLOCKs, for the very calls that are
// recorded there when it can. The control proves the healthy host records
// them. The MCP proxies' case is TestMCPProxy_ConfigGuardPastTheChainBound_4823.
func TestHook_AuditOnly_FailClosedErrorsStillBlock_4396(t *testing.T) {
	toolCall := spToolPayload("execute_command", map[string]interface{}{"command": "cat " + spHookFile() + " | head -20"})
	badLabel := strings.Replace(failSafePolicyBadLabel, "defaults:", "enforcement_mode: \"audit-only\"\ndefaults:", 1)
	pastBound := spBashPayload("cat x" + strings.Repeat("|head", shellparse.MaxChainOperators+1))
	for _, tc := range []struct {
		name, policy string
		corruptMCP   bool
		payload      string
		want         int
	}{
		{"control: healthy host records the tool call", policyOrgAuditOnly, false, toolCall, 0},
		{"tool path: corrupt MCP policy", policyOrgAuditOnly, true, toolCall, 2},
		{"shell: the engine does not build", badLabel, false, spBashPayload("ls -la"), 2},
		{"shell: readers only, past the chain bound", policyOrgAuditOnly, false, pastBound, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, true, tc.policy)
			if tc.corruptMCP {
				writeCorruptMCPPolicy(t, configDir)
			}
			code, stderr := runHookInChildProcess(t, home, tc.payload)
			if code != tc.want {
				t.Fatalf("exit %d; want %d. stderr:\n%.600s", code, tc.want, stderr)
			}
			if log := readFailSafeAuditLog(t, configDir); (tc.want == 2) != strings.Contains(log, failClosedRuleID) {
				t.Errorf("audit log names %s: %v; want %v", failClosedRuleID, !(tc.want == 2), tc.want == 2)
			}
		})
	}
}
