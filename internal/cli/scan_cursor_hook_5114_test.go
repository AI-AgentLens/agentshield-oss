package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `agentshield scan` takes its "Hook integrity" line from the watchdog's
// hook checks. A ~/.cursor/hooks.json that holds AgentShield's entry and that
// Cursor ignores (no numeric "version") printed "verified" while no command
// was evaluated in Cursor (#5114). The line must fail for that file, pass for
// the file setup writes today, and the check is counted either way.
func TestScanTamper_CursorHookFileCursorIgnores(t *testing.T) {
	const entry = `"hooks": {"beforeShellExecution": [{"command": "agentshield hook", "show_output": true}]}`
	pinManagedSettingsPath(t)
	cfg := tamperTestConfig(t, true)
	hooksPath := filepath.Join(os.Getenv("HOME"), ".cursor", "hooks.json")

	integrityLine := func(out string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "Hook integrity:") {
				return l
			}
		}
		return ""
	}

	writeSettingsFile(t, hooksPath, `{`+entry+`}`) // the file setup wrote before #5113
	out, deadPassed, deadTotal := captureTamperSection(t, cfg)
	if l := integrityLine(out); !strings.Contains(l, "❌") || !strings.Contains(l, "tamper detected") {
		t.Errorf("a hooks.json Cursor ignores: Hook integrity line = %q; want ❌ tamper detected\n%s", l, out)
	}

	writeSettingsFile(t, hooksPath, `{"version": 1, `+entry+`}`)
	out, livePassed, liveTotal := captureTamperSection(t, cfg)
	if l := integrityLine(out); !strings.Contains(l, "✅") || !strings.Contains(l, "verified") {
		t.Errorf("the file setup writes today: Hook integrity line = %q; want ✅ verified\n%s", l, out)
	}

	if deadTotal != liveTotal {
		t.Errorf("total moved %d → %d; hook integrity is counted either way", deadTotal, liveTotal)
	}
	if livePassed-deadPassed != 1 {
		t.Errorf("passed %d → %d; want the hook integrity check to move it by exactly one", deadPassed, livePassed)
	}
}
