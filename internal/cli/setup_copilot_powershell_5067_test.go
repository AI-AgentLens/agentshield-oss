package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/hookentry"
)

// #5067: on Windows Copilot CLI ran setup's "bash" command in bash, which
// drops the backslashes, so the hook could not start and every tool call was
// refused. Setup writes a "powershell" command there. setupGOOS is pinned, so
// the Windows rows run on every platform; what status and the watchdog make
// of the file on Windows is hookentry's TestCopilotHookFile_PowerShellKey.

func pinSetupGOOS(t *testing.T, goos string) {
	t.Helper()
	prev := setupGOOS
	setupGOOS = goos
	t.Cleanup(func() { setupGOOS = prev })
}

// The whole file, byte for byte. The macOS and Linux text is what setup wrote
// before #5067.
func TestCopilotHookFile_BytesPerOS(t *testing.T) {
	const posix = `{
  "hooks": {
    "PreToolUse": [
      {
        "bash": "/opt/homebrew/bin/agentshield hook",
        "env": {
          "AGENTSHIELD_AGENT_ID": "copilot-cli"
        },
        "timeoutSec": 30,
        "type": "command"
      }
    ]
  },
  "version": 1
}
`
	windows := func(program string) string {
		return `{
  "hooks": {
    "PreToolUse": [
      {
        "env": {
          "AGENTSHIELD_AGENT_ID": "copilot-cli"
        },
        "powershell": "$LASTEXITCODE = $null; & '` + program + `' hook; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE",
        "timeoutSec": 30,
        "type": "command"
      }
    ]
  },
  "version": 1
}
`
	}
	for _, tc := range []struct{ goos, bin, want string }{
		{"darwin", "/opt/homebrew/bin/agentshield", posix},
		{"linux", "/opt/homebrew/bin/agentshield", posix},
		{"darwin", "/a&b/agentshield", strings.Replace(posix, "/opt/homebrew/bin", `/a\u0026b`, 1)},
		{"windows", `C:\Tools\agentshield.exe`, windows(`C:\\Tools\\agentshield.exe`)},
		{"windows", `C:\Users\John Smith\agentshield.exe`, windows(`C:\\Users\\John Smith\\agentshield.exe`)},
		{"windows", `C:\Users\O'Brien\agentshield.exe`, windows(`C:\\Users\\O''Brien\\agentshield.exe`)},
	} {
		pinSetupGOOS(t, tc.goos)
		got, err := copilotHookFileJSON(copilotHookFile(tc.bin))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("%s, %s: setup writes\n%s\nwant\n%s", tc.goos, tc.bin, got, tc.want)
		}
	}
}

// copilotSetup5067 pins the OS and an agentshield in a folder with a space
// and a quote, and returns the hook file's path, that binary, and a run of
// the real setup command.
func copilotSetup5067(t *testing.T, goos string) (path, bin string, run func(disable bool) (string, error)) {
	t.Helper()
	_, copilotDir := withCopilotSetup(t, false)
	bin = filepath.Join(t.TempDir(), "John O'Brien", exeName("agentshield"))
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := agentShieldPathCandidates
	agentShieldPathCandidates = []string{bin}
	t.Cleanup(func() { agentShieldPathCandidates = prev })
	pinSetupGOOS(t, goos)
	run = func(disable bool) (string, error) {
		disableFlag = disable
		var err error
		out := captureStdout(t, func() { err = setupCopilotCLICommand(nil, nil) })
		return out, err
	}
	return filepath.Join(copilotDir, "hooks", "agentshield.json"), bin, run
}

// copilotEntries is the entries of one event in the hook file at path.
func copilotEntries(t *testing.T, path, event string) []map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version int
		Hooks   map[string][]map[string]interface{}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%v:\n%s", err, data)
	}
	if doc.Version != 1 {
		t.Fatalf("version = %d, Copilot CLI wants 1:\n%s", doc.Version, data)
	}
	return doc.Hooks[event]
}

func writeCopilotFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Install, re-run and --disable on Windows, from no file and from each file
// an earlier setup may have left.
func TestSetupCopilotCLI_Windows_InstallRepairDisable(t *testing.T) {
	const marker = `"env":{"AGENTSHIELD_AGENT_ID":"copilot-cli"},"timeoutSec":30`
	for name, before := range map[string]string{
		"no file":                           "",
		"main's bash-only file":             `{"version":1,"hooks":{"PreToolUse":[{"type":"command","bash":"C:\\Tools\\agentshield.exe hook",` + marker + `}]}}`,
		"the PowerShell form, an old path":  `{"version":1,"hooks":{"PreToolUse":[{"type":"command","powershell":"$LASTEXITCODE = $null; & 'C:\\Old\\agentshield.exe' hook; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE",` + marker + `}]}}`,
		"two of ours, one per form":         `{"version":1,"hooks":{"PreToolUse":[{"bash":"C:\\Tools\\agentshield.exe hook",` + marker + `},{"powershell":"$LASTEXITCODE = $null; & 'C:\\Old\\agentshield.exe' hook; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE",` + marker + `}]}}`,
		"ours, switched off for every hook": `{"version":1,"disableAllHooks":true,"hooks":{"PreToolUse":[{"bash":"C:\\Tools\\agentshield.exe hook",` + marker + `}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			path, bin, run := copilotSetup5067(t, "windows")
			if before != "" {
				writeCopilotFile(t, path, before)
			}
			if out, err := run(false); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			want, err := copilotHookFileJSON(copilotHookFile(bin))
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(want) {
				t.Fatalf("setup left (%v)\n%s\nwant\n%s", err, got, want)
			}
			entry := copilotEntries(t, path, "PreToolUse")[0]
			if entry["powershell"] != hookentry.PowerShellCommand(bin) {
				t.Errorf("powershell = %q, want the command for %s", entry["powershell"], bin)
			}
			if _, has := entry["bash"]; has {
				t.Errorf("a bash command Windows never runs: %v", entry)
			}
			if env, _ := entry["env"].(map[string]interface{}); env["AGENTSHIELD_AGENT_ID"] != "copilot-cli" {
				t.Errorf("env = %v, want AGENTSHIELD_AGENT_ID=copilot-cli", entry["env"])
			}

			if out, err := run(false); err != nil || !strings.Contains(out, "already configured") {
				t.Errorf("second run: %v\n%s", err, out)
			}
			if again, _ := os.ReadFile(path); string(again) != string(want) {
				t.Errorf("second run rewrote the file:\n%s", again)
			}
			if out, err := run(true); err != nil {
				t.Errorf("--disable: %v\n%s", err, out)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("--disable left the file: %v", err)
			}
		})
	}
}

// Hooks a user added to AgentShield's file stay as they were, in their place,
// through a repair, a re-run and --disable, on every OS.
func TestSetupCopilotCLI_KeepsUserHooksInOurFile(t *testing.T) {
	const (
		first  = `{"type":"command","bash":"lint-a && b","powershell":"lint-a.ps1","timeoutSec":12345678901234567890}`
		last   = `{"type":"command","command":"lint-z"}`
		post   = `{"type":"command","bash":"notify"}`
		oldWin = `{"type":"command","bash":"C:\\Tools\\agentshield.exe hook","env":{"AGENTSHIELD_AGENT_ID":"copilot-cli"},"timeoutSec":30}`
	)
	parse := func(s string) (m map[string]interface{}) {
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			path, bin, run := copilotSetup5067(t, goos)
			writeCopilotFile(t, path, fmt.Sprintf(`{"version":1,"hooks":{"PreToolUse":[%s,%s,%s,%s],"PostToolUse":[%s]}}`, first, oldWin, last, oldWin, post))
			check := func(when string, pre ...map[string]interface{}) {
				t.Helper()
				if got := copilotEntries(t, path, "PreToolUse"); !reflect.DeepEqual(got, pre) {
					t.Errorf("%s: PreToolUse = %v\nwant %v", when, got, pre)
				}
				if got := copilotEntries(t, path, "PostToolUse"); !reflect.DeepEqual(got, []map[string]interface{}{parse(post)}) {
					t.Errorf("%s: PostToolUse = %v", when, got)
				}
				if data, _ := os.ReadFile(path); !strings.Contains(string(data), "12345678901234567890") {
					t.Errorf("%s: a user's number was rewritten:\n%s", when, data)
				}
			}
			entry, _ := json.Marshal(copilotHookEntry(bin))
			for _, when := range []string{"repair", "re-run"} {
				if out, err := run(false); err != nil || strings.Contains(out, "already configured") != (when == "re-run") {
					t.Fatalf("%s: %v\n%s", when, err, out)
				}
				check(when, parse(first), parse(string(entry)), parse(last))
			}
			if out, err := run(true); err != nil || !strings.Contains(out, "other hooks in that file are kept") {
				t.Fatalf("--disable: %v\n%s", err, out)
			}
			check("--disable", parse(first), parse(last))
			if ours, _ := isAgentShieldCopilotHookFile(path); ours {
				t.Error("--disable left our entry")
			}

			// The user's only hook is under another event.
			writeCopilotFile(t, path, fmt.Sprintf(`{"version":1,"hooks":{"PreToolUse":[%s],"PostToolUse":[%s]}}`, oldWin, post))
			for _, disable := range []bool{false, true} {
				if out, err := run(disable); err != nil {
					t.Fatalf("disable %v: %v\n%s", disable, err, out)
				}
				if got := copilotEntries(t, path, "PostToolUse"); !reflect.DeepEqual(got, []map[string]interface{}{parse(post)}) {
					t.Errorf("disable %v: PostToolUse = %v", disable, got)
				}
			}
		})
	}
}

// What counts as our entry in the PowerShell form. With setup's marker any
// program counts, as in the bash form (a dev build, a test binary); the text
// itself must be exactly setup's.
func TestIsAgentShieldCopilotEntry_PowerShell(t *testing.T) {
	mark := map[string]interface{}{"AGENTSHIELD_AGENT_ID": "copilot-cli"}
	ours := hookentry.PowerShellCommand(`C:\Users\O'Brien x\agentshield.exe`)
	for _, tc := range []struct {
		name  string
		entry map[string]interface{}
		want  bool
	}{
		{"setup's", map[string]interface{}{"powershell": ours, "env": mark}, true},
		{"setup's, any binary", map[string]interface{}{"powershell": hookentry.PowerShellCommand(`C:\t\cli.test.exe`), "env": mark}, true},
		{"no marker: ours on Windows only, as in the bash form", map[string]interface{}{"powershell": ours}, hookentry.MatchesPowerShellCommand(ours)},
		{"no marker, another program", map[string]interface{}{"powershell": hookentry.PowerShellCommand(`C:\t\other.exe`)}, false},
		{"another agent id", map[string]interface{}{"powershell": hookentry.PowerShellCommand(`C:\t\other.exe`), "env": map[string]interface{}{"AGENTSHIELD_AGENT_ID": "codex"}}, false},
		{"marker, a user's script", map[string]interface{}{"powershell": "my-guard.ps1", "env": mark}, false},
		{"marker, ends in hook", map[string]interface{}{"powershell": "my-guard.ps1 hook", "env": mark}, false},
		{"marker, more after ours", map[string]interface{}{"powershell": ours + "; exit 0", "env": mark}, false},
		{"marker, no check for an unset exit code", map[string]interface{}{"powershell": `& 'C:\x\agentshield.exe' hook; exit $LASTEXITCODE`, "env": mark}, false},
		{"marker, ours in another key", map[string]interface{}{"command": ours, "env": mark}, false},
		{"nothing", map[string]interface{}{}, false},
	} {
		if got := isAgentShieldCopilotEntry(tc.entry); got != tc.want {
			t.Errorf("%s: ours = %v, want %v (%v)", tc.name, got, tc.want, tc.entry)
		}
	}
}

// TestWithUserCopilotHooks_DisableAllHooks: hooks a user switched off stay off
// when --disable removes ours. A setup run drops the key, as it would switch
// ours off too.
func TestWithUserCopilotHooks_DisableAllHooks(t *testing.T) {
	const file = `{"version":1,"disableAllHooks":%s,"hooks":{"PreToolUse":[{"type":"command","bash":"/opt/agentshield hook"},{"type":"command","bash":"lint"}]}}`
	for value, want := range map[string]bool{"true": true, "false": false, `"yes"`: false} {
		doc, ok := withUserCopilotHooks([]byte(fmt.Sprintf(file, value)), nil)
		if got := doc["disableAllHooks"] == true; !ok || got != want {
			t.Errorf("--disable, value %s: kept %v (ok %v), want %v", value, got, ok, want)
		}
		doc, ok = withUserCopilotHooks([]byte(fmt.Sprintf(file, value)), copilotHookEntry("/opt/agentshield"))
		if _, has := doc["disableAllHooks"]; !ok || has {
			t.Errorf("setup, value %s: the key stayed (ok %v)", value, ok)
		}
	}
}
