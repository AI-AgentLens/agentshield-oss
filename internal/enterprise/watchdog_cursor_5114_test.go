package enterprise

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// cursorEntry is the hook entry `setup cursor` writes, as the value of the
// top-level "hooks" key.
const cursorEntry = `"hooks": {"beforeShellExecution": [{"command": "agentshield hook", "show_output": true}]}`

// cursorHookChecks writes hooksJSON as ~/.cursor/hooks.json in a fresh HOME
// and returns every hook-cursor check the watchdog reports. All of them: a
// second check behind the first would be a false alarm or a hidden pass.
func cursorHookChecks(t *testing.T, hooksJSON string) []WatchdogCheck {
	t.Helper()
	home := t.TempDir()
	testhome.Set(t, home)
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "hooks.json"), []byte(hooksJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(home, ".agentshield")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var found []WatchdogCheck
	for _, c := range RunWatchdogOnce(configDir) {
		if c.Name == "hook-cursor" {
			found = append(found, c)
		}
	}
	return found
}

// TestWatchdog_CursorHookFileCursorIgnores (#5114): Cursor runs no hook from a
// hooks.json that fails its own top-level check, so AgentShield's entry in
// such a file is a dead hook. The watchdog used to pass every one of these
// files, because it only looked for the entry. Deleting the "version" line is
// then a tamper nothing reports.
func TestWatchdog_CursorHookFileCursorIgnores(t *testing.T) {
	for _, tc := range []struct {
		name    string
		file    string
		passes  bool
		message string // substring of the failing check's message
	}{
		// The entry is there and Cursor ignores the file: these passed before #5114.
		{"the file setup wrote before #5113: no version", `{` + cursorEntry + `}`, false, `no "version"`},
		{"version removed by hand, other keys kept", `{"note": "x", ` + cursorEntry + `}`, false, `no "version"`},
		{"version as a string", `{"version": "1", ` + cursorEntry + `}`, false, "not a number"},
		{"version null", `{"version": null, ` + cursorEntry + `}`, false, "not a number"},
		{"version true", `{"version": true, ` + cursorEntry + `}`, false, "not a number"},
		{"version 0", `{"version": 0, ` + cursorEntry + `}`, false, "positive integer"},
		{"version negative", `{"version": -1, ` + cursorEntry + `}`, false, "positive integer"},
		{"version fractional", `{"version": 1.5, ` + cursorEntry + `}`, false, "positive integer"},
		// Off Windows the entry test is a substring test, so these two also
		// passed: the marker text is in a file Cursor cannot load.
		{"truncated file that still holds the entry text", `{"version": 1, ` + cursorEntry, false, "not a JSON object"},
		{"hooks is an array, the entry text sits elsewhere", `{"version": 1, "hooks": [], "was": "agentshield hook"}`, false, `"hooks" is not an object`},
		// Cursor strips comments as text, so two slashes inside a string cut
		// the file in half and Cursor cannot parse it.
		{"two slashes inside a string, after the entry", `{"version": 1, ` + cursorEntry + `, "note": "see https://example.com/x"}`, false, "not a JSON object"},
		// #5184: the entry is looked for in the text Cursor parses. When the
		// two slashes come first, Cursor's stripping cuts the entry away too.
		{"two slashes inside a string, before the entry", `{"version": 1, "note": "see https://example.com/x", ` + cursorEntry + `}`, false, "does not contain"},
		// #5184: an entry that is commented out is not a hook Cursor runs.
		// Cursor loads these files, so the version check has nothing to say;
		// the raw-text entry test passed them, on main as well.
		{"the entry is commented out with a line comment", `{"version": 1, "hooks": {"beforeShellExecution": [` + "\n" + `// {"command": "agentshield hook", "show_output": true}` + "\n" + `]}}`, false, "does not contain"},
		{"the entry is commented out with a block comment", `{"version": 1, "hooks": {"beforeShellExecution": [/* {"command": "agentshield hook"} */]}}`, false, "does not contain"},
		{"the entry is commented out, another hook is live", `{"version": 1, "hooks": {"beforeShellExecution": [/* {"command": "agentshield hook"}, */ {"command": "echo ok"}]}}`, false, "does not contain"},
		// #5185 review, finding 1: text that only becomes the entry when a
		// comment between its halves is removed is not the entry. Cursor runs
		// `echo ok` from this file and nothing else. It failed before #5185
		// and must keep failing.
		{"a note that becomes the entry text only after stripping", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "echo ok"}]}, "note": "agentshield /**/hook"}`, false, "does not contain"},
		// Known residual, pinned (same answer as main): Cursor removes the
		// comment inside this command string and does run the hook, so this
		// failure is a false alarm. The raw text never holds the entry, and
		// accepting text joined by stripping is what finding 1 forbids. It
		// needs the structural entry test (#5184).
		{"residual: a block comment inside the command string", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "agentshield /**/hook", "show_output": true}]}}`, false, "does not contain"},
		{"the version sits only inside a comment", `{/* "version": 1, */ ` + cursorEntry + `}`, false, `no "version"`},

		// Files Cursor loads, with the entry: still pass.
		{"the file setup writes today", `{"version": 1, ` + cursorEntry + `}`, true, ""},
		{"a later format version", `{"version": 2, ` + cursorEntry + `}`, true, ""},
		{"version 1.0 is the integer 1 in JSON", `{"version": 1.0, ` + cursorEntry + `}`, true, ""},
		// Cursor reads the file as JSON with comments, so a commented file is
		// live. Failing it would be a false tamper alarm on every interval
		// (found by the Opus pass on this change).
		{"a line comment above the object", "// managed by IT\n" + `{"version": 1, ` + cursorEntry + `}`, true, ""},
		{"a block comment inside the object", `{"version": 1, /* shell */ ` + cursorEntry + `}`, true, ""},
		// The command is written with a JSON escape, and a comment holds the
		// plain text. Cursor decodes the escape and runs the hook. The raw-text
		// test passes this file because of the comment; the parsed-text
		// condition must not take that away (#5185 review, finding 2).
		{"an escaped command, the plain text in a comment", "// agentshield hook\n" + `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "agentshield \u0068ook"}]}}`, true, ""},

		// Controls: the entry is gone. These failed before #5114 and fail the
		// same way now, on the entry test, whatever the version says.
		{"control: entry removed, version fine", `{"version": 1, "hooks": {}}`, false, "does not contain"},
		{"control: entry removed, no version", `{"hooks": {}}`, false, "does not contain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checks := cursorHookChecks(t, tc.file)
			if len(checks) != 1 {
				t.Fatalf("watchdog reported %d hook-cursor checks, want exactly 1: %+v", len(checks), checks)
			}
			c := checks[0]
			if c.Passed != tc.passes {
				t.Fatalf("hook-cursor Passed = %v, want %v (message %q)", c.Passed, tc.passes, c.Message)
			}
			if !tc.passes && !strings.Contains(c.Message, tc.message) {
				t.Errorf("hook-cursor message = %q, want it to contain %q", c.Message, tc.message)
			}
			if tc.passes && c.Message != "" {
				t.Errorf("a passing hook-cursor check carries a message: %q", c.Message)
			}
		})
	}
}

// TestWatchdog_CursorVersionCheckIsCursorOnly (#5114): the top-level rules are
// Cursor's. Windsurf's and Codex's hooks.json carry no "version" and their
// hooks run, so the same file shape must keep passing for them.
func TestWatchdog_CursorVersionCheckIsCursorOnly(t *testing.T) {
	home := t.TempDir()
	testhome.Set(t, home)
	configDir := filepath.Join(home, ".agentshield")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(home, ".codeium", "windsurf", "hooks.json"): `{"hooks": {"pre_run_command": [{"command": "agentshield hook", "show_output": true}]}}`,
		filepath.Join(home, ".codex", "hooks.json"):               `{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "agentshield hook"}]}]}}`,
	}
	for path, body := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for _, c := range RunWatchdogOnce(configDir) {
		if c.Name != "hook-windsurf" && c.Name != "hook-codex" {
			continue
		}
		seen[c.Name] = true
		if !c.Passed {
			t.Errorf("%s failed for a file with no \"version\": %q", c.Name, c.Message)
		}
	}
	if !seen["hook-windsurf"] || !seen["hook-codex"] {
		t.Fatalf("precondition: want a hook-windsurf and a hook-codex check, got %v", seen)
	}
}
