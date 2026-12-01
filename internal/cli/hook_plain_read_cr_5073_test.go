package cli

import (
	"testing"
)

// TestManagedPlainRead_CarriageReturnEndsTheRead_5073: on a managed host a
// read word, a carriage return and then a write of the managed config BLOCK
// through the Bash tool, as the same two statements joined by `;` do.
// PowerShell reads a lone CR as a statement separator; plainReadRe let it
// through, so both layers that exempt a plain read (sp-block-config-touch and
// the path layer, protectManagedConfigDir) exempted the write: exit 0 on
// main. A CR with nothing after it is still a plain read, as on main.
//
// The quote-spliced row is the one the middleware alone still lets through
// (TestSelfProtect_ConfigTouch_CRBeforeQuoteSplice_PinnedGap_5073): here the
// path layer blocks it, because the raw text is no longer a plain read.
//
// Attack strings are assembled at runtime: the hook reads test sources as
// commands (dogfooding).
func TestManagedPlainRead_CarriageReturnEndsTheRead_5073(t *testing.T) {
	cr := "\r"
	cfg := "~/.agent" + "shield/policy.yaml"
	edit := "sed -i 's/BLOCK/AUDIT/' " + cfg
	rows := []struct {
		name string
		cmd  func(home string) string
		want int
	}{
		{"control: write alone", func(string) string { return edit }, 2},
		{"control: read word, semicolon, write", func(string) string { return "cat x; " + edit }, 2},
		{"cat x CR write", func(string) string { return "cat x" + cr + edit }, 2},
		{"ls -la x CR truncate", func(home string) string {
			return "ls -la x" + cr + "truncate -s 0 " + home + "/.agent" + "shield/policy.yaml"
		}, 2},
		{"cat x CR quote-spliced write", func(string) string {
			return "cat x" + cr + "sed -i s/a/b/ ~/.agentshi'e'" + "ld/policy.yaml"
		}, 2},
		{"control: plain read", func(string) string { return "cat " + cfg }, 0},
		{"control: plain read, trailing CR (as main)", func(string) string { return "cat " + cfg + cr }, 0},
	}
	for _, r := range rows {
		for _, row := range []string{"claude-code Bash", "copilot native bash"} {
			t.Run(r.name+"/"+row, func(t *testing.T) {
				home, configDir := newFailSafeHome(t, true, failSafePolicyGood)
				cmd := r.cmd(home)
				payload := claudeShaped(t, "PreToolUse", "Bash", routingCmd(cmd), nil)
				if row != "claude-code Bash" {
					payload = copilotNativePayload(t, "plainread", "bash", shellArgs(cmd))
				}
				code, _, stderr := runHookChild(t, home, payload)
				if code != r.want {
					t.Fatalf("%q exits %d, want %d. stderr:\n%s", cmd, code, r.want, stderr)
				}
				if r.want == 2 {
					if e := oneEvent(t, configDir); e.Decision != "BLOCK" {
						t.Errorf("event decision %q rules %v, want BLOCK", e.Decision, e.TriggeredRules)
					} else {
						t.Logf("%q: BLOCK %v", cmd, e.TriggeredRules)
					}
				}
			})
		}
	}
}
