package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/enterprise"
)

// #5084: `agentshield status` printed a hook line for Windsurf, Cursor and
// OpenClaw only. A default install of Claude Code, Codex, Gemini CLI or
// Copilot CLI got no line at all, working or not. These tests run the real
// setup commands into a throwaway home and read the real status output.

// statusHome is a throwaway home for a status run: an agentshield binary
// setup can find, no COPILOT_HOME, and Claude Code's managed settings pointed
// at a path that does not exist, so the machine's own file is never read. It
// returns the home and the managed settings path.
func statusHome(t *testing.T) (home, managed string) {
	t.Helper()
	home = filepath.Dir(filepath.Dir(setupClaudeHome(t)))
	disableFlag = false
	t.Setenv("COPILOT_HOME", "")
	managed = filepath.Join(t.TempDir(), "managed-settings.json")
	prev := enterprise.ClaudeManagedSettingsPath
	enterprise.ClaudeManagedSettingsPath = func() string { return managed }
	t.Cleanup(func() { enterprise.ClaudeManagedSettingsPath = prev })
	return home, managed
}

// statusHookSection runs `agentshield status` and returns the lines of its
// "Shell Command Hooks" section.
func statusHookSection(t *testing.T) []string {
	t.Helper()
	out := captureStdout(t, func() {
		if err := statusCommand(statusCmd, nil); err != nil {
			t.Fatal(err)
		}
	})
	var section []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, "Shell Command Hooks"):
			in = true
		case in && strings.TrimSpace(line) == "":
			return section
		case in:
			section = append(section, line)
		}
	}
	t.Fatalf("status printed no Shell Command Hooks section:\n%s", out)
	return nil
}

// hookLine is the section's line for one surface.
func hookLine(t *testing.T, section []string, name string) string {
	t.Helper()
	for _, line := range section {
		if strings.Contains(line, " "+name+": ") {
			return line
		}
	}
	t.Fatalf("status printed no %s line:\n%s", name, strings.Join(section, "\n"))
	return ""
}

// setupFourSurfaces runs the real setup for Claude Code, Codex, Gemini CLI
// and Copilot CLI into the current throwaway home.
func setupFourSurfaces(t *testing.T) {
	t.Helper()
	runs := []struct {
		name string
		run  func() error
	}{
		{"claude-code", func() error { return setupClaudeCodeCommand(setupClaudeCodeCmd, nil) }},
		{"codex", func() error { return setupCodexCommand(nil, nil) }},
		{"gemini-cli", func() error { return setupGeminiCLICommand(nil, nil) }},
		{"copilot-cli", func() error { return setupCopilotCLICommand(nil, nil) }},
	}
	for _, r := range runs {
		var err error
		out := captureStdout(t, func() { err = r.run() })
		if err != nil {
			t.Fatalf("setup %s: %v\n%s", r.name, err, out)
		}
	}
}

// newHookSurfaces are the four lines #5084 adds, in the order status prints
// them, each with the file setup writes.
func newHookSurfaces(home string) []struct{ name, path string } {
	return []struct{ name, path string }{
		{"Claude Code", claudeSettingsPath(home)},
		{"Codex", codexHooksPath(home)},
		{"Gemini CLI", geminiSettingsPath(home)},
		{"Copilot CLI", copilotHookFilePath(home)},
	}
}

func TestStatus_ReportsTheHookEverySetupWrites_5084(t *testing.T) {
	home, _ := statusHome(t)
	setupFourSurfaces(t)

	section := statusHookSection(t)
	for _, s := range newHookSurfaces(home) {
		if _, err := os.Stat(s.path); err != nil {
			t.Fatalf("setup wrote no %s: status and setup disagree on the path: %v", s.path, err)
		}
		want := "  ✅ " + s.name + ": hook active (" + s.path + ")"
		if got := hookLine(t, section, s.name); got != want {
			t.Errorf("%s line:\n got  %q\n want %q", s.name, got, want)
		}
	}

	// The section's order: the old lines keep their places, the new ones sit
	// between Cursor and OpenClaw.
	order := []string{"Windsurf", "Cursor", "Claude Code", "Codex", "Gemini CLI", "Copilot CLI", "OpenClaw"}
	if len(section) != len(order) {
		t.Fatalf("section has %d lines, want %d:\n%s", len(section), len(order), strings.Join(section, "\n"))
	}
	for i, name := range order {
		if !strings.Contains(section[i], " "+name+": ") {
			t.Errorf("line %d is %q, want the %s line", i, section[i], name)
		}
	}
}

// With the binary gone, a reporter on Windows no longer vouches for a hook
// file (#5072 pass 2): the command setup writes there names a program that is
// not a file. Off Windows the lines are judged by their words, as Windsurf's
// and Cursor's always were. Claude Code is left out on Windows: setup may
// write exec form there, which is judged by its words on every OS.
func TestStatus_HookLinesAfterTheBinaryIsDeleted_5084(t *testing.T) {
	home, _ := statusHome(t)
	setupFourSurfaces(t)
	bin := resolveAgentShieldPath()
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}

	section := statusHookSection(t)
	for _, s := range newHookSurfaces(home) {
		line := hookLine(t, section, s.name)
		active := strings.Contains(line, "hook active")
		switch {
		case runtime.GOOS != "windows":
			if !active {
				t.Errorf("%s: %q, want hook active (judged by its words off Windows)", s.name, line)
			}
		case s.name == "Claude Code":
		case active:
			t.Errorf("%s: %q, want no hook active once %s is gone", s.name, line, bin)
		}
	}
}

func TestStatus_HookLineStates_5084(t *testing.T) {
	home, _ := statusHome(t)

	// No file.
	section := statusHookSection(t)
	for _, s := range newHookSurfaces(home) {
		want := "  ⬚  " + s.name + ": not configured"
		if got := hookLine(t, section, s.name); got != want {
			t.Errorf("no file, %s line:\n got  %q\n want %q", s.name, got, want)
		}
	}

	// A file that holds someone else's hook, or no hook, or does not parse.
	lint := filepath.Join(home, "lint-hook")
	bodies := map[string]string{
		"no hooks":      `{"theme":"dark"}`,
		"another hook":  `{"hooks":{"PreToolUse":[{"matcher":"^Bash$","hooks":[{"type":"command","command":"` + filepath.ToSlash(lint) + `"}],"bash":"` + filepath.ToSlash(lint) + `"}]}}`,
		"not JSON":      `{not json`,
		"an empty file": ``,
	}
	for label, body := range bodies {
		for _, s := range newHookSurfaces(home) {
			if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		section := statusHookSection(t)
		for _, s := range newHookSurfaces(home) {
			want := "  ⬚  " + s.name + ": " + filepath.Base(s.path) + " exists but no AgentShield hook"
			if got := hookLine(t, section, s.name); got != want {
				t.Errorf("%s, %s line:\n got  %q\n want %q", label, s.name, got, want)
			}
		}
	}
	// The file names the lines use: a settings file is not called hooks.json.
	for _, s := range newHookSurfaces(home) {
		want := map[string]string{"Claude Code": "settings.json", "Codex": "hooks.json", "Gemini CLI": "settings.json", "Copilot CLI": "agentshield.json"}[s.name]
		if got := filepath.Base(s.path); got != want {
			t.Errorf("%s reads %s, want %s", s.name, got, want)
		}
	}
}

// Claude Code also takes its hook from the machine's managed settings
// (setup claude-code --write-managed). A host whose only hook is there is
// not "not configured".
func TestStatus_ClaudeCodeHookInManagedSettings_5084(t *testing.T) {
	home, managed := statusHome(t)
	out := captureStdout(t, func() {
		if err := setupClaudeCodeCommand(setupClaudeCodeCmd, nil); err != nil {
			t.Fatal(err)
		}
	})
	user := claudeSettingsPath(home)
	withHook, err := os.ReadFile(user)
	if err != nil {
		t.Fatalf("setup claude-code wrote no settings: %v\n%s", err, out)
	}

	// Both files hold the hook: the user's file is the one named.
	if err := os.WriteFile(managed, withHook, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := hookLine(t, statusHookSection(t), "Claude Code"), "  ✅ Claude Code: hook active ("+user+")"; got != want {
		t.Errorf("hook in both files:\n got  %q\n want %q", got, want)
	}

	// Only the managed file holds it: no user file, then a user file without it.
	wantManaged := "  ✅ Claude Code: hook active (managed settings: " + managed + ")"
	if err := os.Remove(user); err != nil {
		t.Fatal(err)
	}
	if got := hookLine(t, statusHookSection(t), "Claude Code"); got != wantManaged {
		t.Errorf("hook only in managed settings, no user file:\n got  %q\n want %q", got, wantManaged)
	}
	if err := os.WriteFile(user, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := hookLine(t, statusHookSection(t), "Claude Code"); got != wantManaged {
		t.Errorf("hook only in managed settings, user file without it:\n got  %q\n want %q", got, wantManaged)
	}

	// A managed file without the hook vouches for nothing.
	if err := os.WriteFile(managed, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := hookLine(t, statusHookSection(t), "Claude Code"), "  ⬚  Claude Code: settings.json exists but no AgentShield hook"; got != want {
		t.Errorf("no hook in either file:\n got  %q\n want %q", got, want)
	}
}

// The three lines status already printed are unchanged, byte for byte, in
// every state they have. The wanted strings are copied from status.go as it
// was before #5084.
func TestStatus_WindsurfCursorOpenClawLinesUnchanged_5084(t *testing.T) {
	home, _ := statusHome(t)
	windsurf := filepath.Join(home, ".codeium", "windsurf", "hooks.json")
	cursor := filepath.Join(home, ".cursor", "hooks.json")
	openclawDir := filepath.Join(home, ".openclaw", "hooks", "agentshield")
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(state string, want map[string]string) {
		t.Helper()
		section := statusHookSection(t)
		for name, line := range want {
			if got := hookLine(t, section, name); got != line {
				t.Errorf("%s, %s line:\n got  %q\n want %q", state, name, got, line)
			}
		}
	}

	check("empty home", map[string]string{
		"Windsurf": "  ⬚  Windsurf: not configured",
		"Cursor":   "  ⬚  Cursor: not configured",
		"OpenClaw": "  ⬚  OpenClaw: not configured",
	})

	write(windsurf, `{"hooks":{}}`)
	write(cursor, `{"version":1,"hooks":{}}`)
	check("files without our hook", map[string]string{
		"Windsurf": "  ⬚  Windsurf: hooks.json exists but no AgentShield hook",
		"Cursor":   "  ⬚  Cursor: hooks.json exists but no AgentShield hook",
	})

	// The command setup writes: the binary's path, then "hook". JSON needs
	// the backslashes of a Windows path doubled.
	ours := strings.ReplaceAll(resolveAgentShieldPath(), `\`, `\\`) + " hook"
	write(windsurf, `{"hooks":{"pre_run_command":[{"command":"`+ours+`"}]}}`)
	write(cursor, `{"version":1,"hooks":{"beforeShellExecution":[{"command":"`+ours+`"}]}}`)
	write(filepath.Join(openclawDir, "handler.ts"), "// handler\n")
	check("hooks installed", map[string]string{
		"Windsurf": "  ✅ Windsurf: hook active (" + windsurf + ")",
		"Cursor":   "  ✅ Cursor: hook active (" + cursor + ")",
		"OpenClaw": "  ⚠  OpenClaw: bootstrap instruction only — commands are NOT evaluated (" + openclawDir + ")",
	})

	// The new lines are added between them and change none of them: with all
	// four other surfaces set up, the same three lines come out.
	setupFourSurfaces(t)
	check("hooks installed, four more surfaces set up", map[string]string{
		"Windsurf": "  ✅ Windsurf: hook active (" + windsurf + ")",
		"Cursor":   "  ✅ Cursor: hook active (" + cursor + ")",
		"OpenClaw": "  ⚠  OpenClaw: bootstrap instruction only — commands are NOT evaluated (" + openclawDir + ")",
	})
}
