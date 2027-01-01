package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/hookentry"
)

// commentedOutCursorHooks is a hooks.json Cursor loads (comments are allowed,
// the version is right) and from which it runs no AgentShield hook: the entry
// is commented out. Checked against the loader code of Cursor CLI 2026.11.22.
const commentedOutCursorHooks = `{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      // {"command": "agentshield hook", "show_output": true}
    ]
  }
}
`

// The entry test reads the text Cursor parses (#5184). Once #5114 taught
// CursorConfigProblem to read comments, a commented-out entry had nothing
// left to stop it: status said "hook active" and setup said "already
// configured" for a file that evaluates no command.
func TestCursorCommentedOutEntry_IsNotAHook_5184(t *testing.T) {
	if p := hookentry.CursorConfigProblem([]byte(commentedOutCursorHooks)); p != "" {
		t.Fatalf("precondition: Cursor loads this file, but CursorConfigProblem says %q", p)
	}

	t.Run("status does not call it active", func(t *testing.T) {
		home := t.TempDir()
		writeCursorHooks(t, home, commentedOutCursorHooks)
		out, code := runSetupChildEnv(t, homeAt(home), t.TempDir(), home, "status")
		if code != 0 {
			t.Fatalf("agentshield status exited %d:\n%s", code, out)
		}
		if strings.Contains(out, "✅ Cursor: hook active") || !strings.Contains(out, "Cursor: hooks.json exists but no AgentShield hook") {
			t.Fatalf("status must say the file holds no AgentShield hook:\n%s", out)
		}
	})

	t.Run("setup does not call it configured, and leaves the file alone", func(t *testing.T) {
		home := t.TempDir()
		writeCursorHooks(t, home, commentedOutCursorHooks)
		out := runSetupCursor(t, home)
		if strings.Contains(out, "already configured") || !strings.Contains(out, "Existing hooks.json found") {
			t.Fatalf("setup must give the add-it-by-hand instructions:\n%s", out)
		}
		if got := string(readCursorHooks(t, home)); got != commentedOutCursorHooks {
			t.Fatalf("setup changed a file it did not understand:\n%s", got)
		}
	})

	t.Run("disable has nothing to set aside", func(t *testing.T) {
		home := t.TempDir()
		writeCursorHooks(t, home, commentedOutCursorHooks)
		out := runSetupCursor(t, home, "--disable")
		if !strings.Contains(out, "does not contain AgentShield") {
			t.Fatalf("disable must report that the file holds no AgentShield hook:\n%s", out)
		}
		if _, err := os.Stat(cursorHooksPath(home)); err != nil {
			t.Fatalf("disable moved a file that holds no AgentShield hook: %v", err)
		}
	})

	// Adding "version" makes Cursor load the file, but not run an entry it
	// never runs, so setup must not call that a repair.
	for name, content := range map[string]string{
		"a narrow matcher":     `{"hooks":{"beforeShellExecution":[{"command":"agentshield hook","matcher":"^never$"}]}}`,
		"under another event":  `{"hooks":{"afterFileEdit":[{"command":"agentshield hook"}]}}`,
		"the words in a note":  `{"note":"agentshield hook","hooks":{}}`,
		"a comment in a value": `{"note":"/*agentshield hook*/","hooks":{}}`,
	} {
		t.Run("setup does not claim a repair: "+name, func(t *testing.T) {
			home := t.TempDir()
			writeCursorHooks(t, home, content)
			out := runSetupCursor(t, home)
			if strings.Contains(out, "repaired") || !strings.Contains(out, "Existing hooks.json found") {
				t.Fatalf("setup must give the add-it-by-hand instructions:\n%s", out)
			}
			if got := string(readCursorHooks(t, home)); got != content {
				t.Fatalf("setup changed the file:\n%s", got)
			}
		})
	}

	t.Run("disable sets aside an entry that runs for some commands", func(t *testing.T) {
		home := t.TempDir()
		writeCursorHooks(t, home, `{"version":1,"hooks":{"beforeShellExecution":[{"command":"agentshield hook","matcher":"^git"}]}}`)
		if out := runSetupCursor(t, home, "--disable"); !strings.Contains(out, "hook disabled for Cursor") {
			t.Fatalf("disable left a hook Cursor runs:\n%s", out)
		}
	})

	// Control: the same file with the comment marker removed is a live hook.
	t.Run("control: the entry uncommented is active", func(t *testing.T) {
		home := t.TempDir()
		writeCursorHooks(t, home, strings.Replace(commentedOutCursorHooks, "// {", "{", 1))
		out, code := runSetupChildEnv(t, homeAt(home), t.TempDir(), home, "status")
		if code != 0 {
			t.Fatalf("agentshield status exited %d:\n%s", code, out)
		}
		if !strings.Contains(out, "✅ Cursor: hook active") {
			t.Fatalf("status must call the uncommented file active:\n%s", out)
		}
	})
}
