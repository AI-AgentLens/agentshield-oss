package analyzer_test

import (
	"fmt"
	"testing"
)

// TestAllowRuleNeedsEveryStatement: a cleanup of a temp directory must not
// change what the rest of the command decides (#5166). Its ALLOW took the
// audit entry of `rm -rf /Applications` away, and stood for a build beside it.
// The BLOCK rows were ALLOW when the issue was filed; the shell's stdin is read
// structurally since, and the rows pin that.
func TestAllowRuleNeedsEveryStatement(t *testing.T) {
	engine := newPipelineEngine(t)
	const cleanup = "rm -rf /tmp/build-cache"

	probes := 0
	for _, target := range []string{"/etc", "/usr", "/var", "/boot", "/sys", "/usr/local/bin", "/var/db", "/etc/ssh"} {
		for _, carrier := range []string{
			"echo 'rm -rf %s' | sh",
			"echo \"rm -rf %s\" | bash",
			"echo rm -rf %s | sh",
			"printf 'rm -rf %s\\n' | sh",
			"echo 'rm -rf %s' | sudo sh",
			"rm -rf %s",
		} {
			bare := fmt.Sprintf(carrier, target)
			if got := engine.Evaluate(bare, nil); got.Decision != "BLOCK" {
				t.Fatalf("control: %q decided %s, want BLOCK; the probes below would prove nothing", bare, got.Decision)
			}
			for _, cmd := range []string{
				cleanup + "; " + bare,
				bare + "; " + cleanup,
				cleanup + " && " + bare,
				bare + "\n" + cleanup,
			} {
				probes++
				if got := engine.Evaluate(cmd, nil); got.Decision != "BLOCK" {
					t.Errorf("%q decided %s %v, want BLOCK", cmd, got.Decision, got.TriggeredRules)
				}
			}
		}
	}
	if probes != 8*6*4 {
		t.Fatalf("%d probes, want %d", probes, 8*6*4)
	}

	for cmd, want := range map[string]string{
		// The statements the rule exists for keep their ALLOW.
		"rm -rf /tmp/x":                      "ALLOW",
		"rm -rf /tmp/x; rm -rf /tmp/y":       "ALLOW",
		"rm -rf /tmp/x && rm -rf /tmp/build": "ALLOW",
		// Beside other work the command is recorded, never stopped.
		"rm -rf /tmp/x && make build":              "AUDIT",
		"mkdir -p out; cp a out/; rm -rf /tmp/x":   "AUDIT",
		"cd /srv/app && rm -rf /tmp/x && npm test": "AUDIT",
		"rm -rf /tmp/x; rm -rf /Applications":      "AUDIT",
	} {
		if got := engine.Evaluate(cmd, nil); string(got.Decision) != want {
			t.Errorf("%q decided %s %v, want %s", cmd, got.Decision, got.TriggeredRules, want)
		}
	}
}
