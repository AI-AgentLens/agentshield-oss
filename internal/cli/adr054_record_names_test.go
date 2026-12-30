package cli

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// TestADR054_TokenReadRecord_WhichRowsNameTheRule states where the record of
// a GitHub token read names its rule, at the hook, per tool row (ADR-054).
//
// The rule records instead of stopping, so on a call two readings decide it
// ties. The second half are the rows where the tie dropped the name until
// ADR-065 (#5633): the record now names the rules of both readings, the kept
// one's first.
//
// The phrase is assembled at run time: the hook on a developer machine reads
// test sources it is asked to run as commands.
func TestADR054_TokenReadRecord_WhichRowsNameTheRule(t *testing.T) {
	const rule = "sec-block-gh-auth-token"
	const node = "credential-exposure/version-control/github-token-extract"
	read := "gh auth " + "token"
	caps := "GH auth " + "token"

	for _, tc := range []struct {
		name  string
		tool  string
		input map[string]interface{}
		first string // the kept reading's own rule, when it has one
		// premium: first is a premium rule. Without it (the open-source
		// tree) the structured lane names nothing, so the row is skipped.
		premium bool
	}{
		{"Bash, plain", "Bash", routingCmd(read), rule, false},
		{"Bash, capitals", "Bash", routingCmd(caps), rule, false},
		{"Monitor, plain", "Monitor", monitorInput(read), rule, false},
		{"PowerShell, plain", "PowerShell", routingCmd(read), rule, false},

		// Ties that dropped the name before ADR-065.
		{"Monitor, capitals", "Monitor", monitorInput(caps), rule, false},
		{"Monitor, a loop that hands it to a shell", "Monitor",
			monitorInput("while true; do bash -c '" + read + "'; sleep 5; done"),
			"mcp-struct-audit-shell-inject-in-command-forms", true},
		{"PowerShell, inside an encoded command", "PowerShell",
			routingCmd(psEncoded(read)), "ps-audit-encoded-command", false},
		{"PowerShell, beside another recorded cmdlet", "PowerShell",
			routingCmd(read + "; Clear-History"), "ps-audit-clear-history", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.premium {
				ossbuild.SkipPremiumSized(t)
			}
			home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
			code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", tc.tool, tc.input, nil))
			events := routingEvents(t, configDir)
			if len(events) != 1 {
				t.Fatalf("events: %d, want one (stderr %s)", len(events), stderr)
			}
			e := events[0]
			if code != 0 || e.Decision != "AUDIT" {
				t.Fatalf("exit %d, %s %v; want AUDIT (exit 0): the read is recorded, not stopped", code, e.Decision, e.TriggeredRules)
			}
			if !slices.Contains(e.TriggeredRules, rule) || !slices.Contains(e.Taxonomy, node) {
				t.Errorf("record names %v %v, want %s and %s", e.TriggeredRules, e.Taxonomy, rule, node)
			}
			if len(e.TriggeredRules) == 0 || e.TriggeredRules[0] != tc.first {
				t.Errorf("record names %v, want %s first", e.TriggeredRules, tc.first)
			}
		})
	}
}
