package cli

import "path/filepath"

// Where setup writes each surface's hook, under setup's home directory
// (setupHome). `agentshield status` reads the same functions, so the file
// status reports on is the file setup wrote (#5084). Copilot CLI's is
// copilotHookFilePath, which also honours COPILOT_HOME.

// claudeSettingsPath is Claude Code's user settings file (setup claude-code).
func claudeSettingsPath(home string) string {
	return filepath.Join(home, ".claude", "settings.json")
}

// geminiSettingsPath is Gemini CLI's settings file (setup gemini-cli).
func geminiSettingsPath(home string) string {
	return filepath.Join(home, ".gemini", "settings.json")
}

// codexHooksPath is Codex's hook file (setup codex).
func codexHooksPath(home string) string {
	return filepath.Join(home, ".codex", "hooks.json")
}
