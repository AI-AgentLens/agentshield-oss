package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const claudeCodePayloadHarmless = `{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"pack-folder","tool_input":{"command":"ls -la"}}`

// #4809, through the real hook: with a rules folder it cannot read, the hook
// says so and still evaluates on the remaining rules; a managed fail_closed
// host refuses the call, as it does for a pack file that does not parse.
func TestHook_UnreadablePackFolder_4809(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user cannot read, made with file modes")
	}
	for _, c := range []struct {
		name       string
		failClosed bool
		mode       os.FileMode
		wantExit   int
		wantNamed  bool
	}{
		{"unmanaged", false, 0o000, 0, true},
		{"managed fail_closed", true, 0o000, 2, true},
		{"control: managed fail_closed, readable folder", true, 0o755, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, c.failClosed, failSafePolicyGood)
			folder := filepath.Join(configDir, "packs", "regex")
			if err := os.MkdirAll(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(folder, c.mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(folder, 0o755) })

			code, stderr := runHookInChildProcess(t, home, claudeCodePayloadHarmless)
			if code != c.wantExit {
				t.Errorf("exit %d; want %d. stderr:\n%s", code, c.wantExit, stderr)
			}
			// The record of an evaluated call says it ran without the folder; a
			// refused call is recorded as refused.
			wantNote := c.wantNamed && c.wantExit == 0
			if noted := strings.Contains(readFailSafeAuditLog(t, configDir), `"policy_degraded"`); noted != wantNote {
				t.Errorf("the record has a policy_degraded note: %v; want %v", noted, wantNote)
			}
			if named := strings.Contains(stderr, folder); named != c.wantNamed {
				t.Errorf("stderr names the folder: %v; want %v:\n%s", named, c.wantNamed, stderr)
			}
		})
	}
}

// The record of a shell command names an enabled pack that did not load, by
// path and without the error, which can quote the file. A pack switched off
// with its `_` name is not missing, so its record says nothing.
func TestHook_FailedPackFileNote_4809(t *testing.T) {
	for file, wantNote := range map[string]bool{"broken.yaml": true, "_broken.yaml": false} {
		t.Run(file, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
			dir := filepath.Join(configDir, "packs")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), []byte("rules: QUOTEDTEXT\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, stderr := runHookInChildProcess(t, home, claudeCodePayloadHarmless); code != 0 {
				t.Fatalf("exit %d; want 0. stderr:\n%s", code, stderr)
			}
			record := readFailSafeAuditLog(t, configDir)
			if noted := strings.Contains(record, `"policy_degraded"`); noted != wantNote {
				t.Errorf("the record has a policy_degraded note: %v; want %v:\n%s", noted, wantNote, record)
			}
			if strings.Contains(record, "QUOTEDTEXT") {
				t.Errorf("the record quotes the pack file:\n%s", record)
			}
		})
	}
}
