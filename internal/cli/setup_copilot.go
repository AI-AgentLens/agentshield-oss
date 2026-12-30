package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/enterprise"
	"github.com/AI-AgentLens/agentshield/internal/hookentry"
	"github.com/spf13/cobra"
)

// GitHub Copilot CLI integration (#4251).
//
// Copilot CLI loads every *.json file in its user hooks directory
// ($COPILOT_HOME/hooks, ~/.copilot/hooks by default) for every session, so
// AgentShield owns one file there rather than editing a shared settings file:
// enabling writes it, disabling removes it, and nothing else in the directory
// is touched. User-level hooks need no per-folder trust; repository hooks
// (.github/hooks) do.
//
// The entry uses the Claude-compatible dialect ("PreToolUse", PascalCase),
// whose payloads go through the same handler as Claude Code's, and sets
// AGENTSHIELD_AGENT_ID so receipts name Copilot rather than Claude Code — the
// payload alone cannot tell them apart. The hook also accepts the native
// "preToolUse" dialect for anyone who writes their own entry.
//
// The command goes in the key Copilot CLI runs on this OS (#5067). It picks
// one with a single function, measured on 1.0.93: a "powershell" command runs
// on Windows whenever there is one, else the "bash" command runs in bash,
// where `C:\...\agentshield.exe hook` loses its backslashes, cannot start,
// and every tool call is refused.

var setupCopilotCLICmd = &cobra.Command{
	Use:   "copilot-cli",
	Short: "Set up AgentShield for GitHub Copilot CLI (PreToolUse hook)",
	Long: `Install or remove a user-level PreToolUse hook so every tool call GitHub
Copilot CLI makes is evaluated by AgentShield before it runs.

The hook is one file, $COPILOT_HOME/hooks/agentshield.json
(~/.copilot/hooks/agentshield.json by default), loaded by every session.

  agentshield setup copilot-cli             # enable hook
  agentshield setup copilot-cli --disable   # disable hook`,
	RunE: setupCopilotCLICommand,
}

func init() {
	setupCopilotCLICmd.Flags().BoolVar(&disableFlag, "disable", false, "Remove AgentShield hooks and disable integration")
	setupCmd.AddCommand(setupCopilotCLICmd)
}

// copilotHome mirrors Copilot CLI's own resolution: COPILOT_HOME, else
// home/.copilot, where home is setup's home directory (setupHome).
func copilotHome(home string) string {
	if h := os.Getenv("COPILOT_HOME"); h != "" {
		return h
	}
	return filepath.Join(home, ".copilot")
}

func copilotHookFilePath(home string) string {
	return filepath.Join(copilotHome(home), "hooks", "agentshield.json")
}

// copilotHookFile is the content AgentShield owns. timeoutSec stays at
// Copilot's 30s default: a timeout is the one hook failure Copilot treats as
// fail-open, and the hook decides in well under a second.
func copilotHookFile(binPath string) map[string]interface{} {
	return map[string]interface{}{
		"version": 1,
		"hooks":   map[string]interface{}{"PreToolUse": []interface{}{copilotHookEntry(binPath)}},
	}
}

// copilotHookEntry is AgentShield's hook for the binary at binPath. On
// Windows it has no "bash" command: Copilot CLI would never run it beside a
// "powershell" one, and it could not start if it did.
func copilotHookEntry(binPath string) map[string]interface{} {
	entry := map[string]interface{}{
		"type":       "command",
		"env":        map[string]interface{}{"AGENTSHIELD_AGENT_ID": "copilot-cli"},
		"timeoutSec": 30,
	}
	if setupGOOS == "windows" {
		entry["powershell"] = hookentry.PowerShellCommand(binPath)
	} else {
		entry["bash"] = binPath + " hook"
	}
	return entry
}

// isAgentShieldCopilotEntry reports whether one PreToolUse entry is one this
// command wrote. Either it runs `<binary> hook`, in the "bash" form or in
// exactly the "powershell" form setup writes on Windows (#5067), and carries
// the AGENTSHIELD_AGENT_ID=copilot-cli marker; or its command names
// agentshield itself, by hookentry's tests (it ends in `agentshield hook`, or
// on Windows is a command setup writes there, #5066). The marker is what
// makes ownership independent of where the binary lives (a dev build, a test
// binary).
func isAgentShieldCopilotEntry(entry map[string]interface{}) bool {
	bash, _ := entry["bash"].(string)
	powershell, _ := entry["powershell"].(string)
	if hookentry.MatchesHookCommand(bash) || hookentry.MatchesPowerShellCommand(powershell) {
		return true
	}
	env, _ := entry["env"].(map[string]interface{})
	_, ourForm := hookentry.PowerShellProgram(powershell)
	return env["AGENTSHIELD_AGENT_ID"] == "copilot-cli" && (strings.HasSuffix(bash, " hook") || ourForm)
}

// isAgentShieldCopilotHookFile reports whether the file at path holds an
// entry this command wrote (isAgentShieldCopilotEntry). A file we cannot
// parse, or one routing elsewhere, is not ours and is never overwritten or
// removed.
func isAgentShieldCopilotHookFile(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var doc struct {
		Hooks map[string][]map[string]interface{} `json:"hooks"`
	}
	if err := json.Unmarshal(stripUTF8BOM(data), &doc); err != nil {
		return false, nil
	}
	for _, entry := range doc.Hooks["PreToolUse"] {
		if isAgentShieldCopilotEntry(entry) {
			return true, nil
		}
	}
	return false, nil
}

// withUserCopilotHooks returns the hook file doc that holds the hooks a user
// added to AgentShield's file (existing), with AgentShield's own entries
// replaced by replacement, in the first one's place, or dropped when
// replacement is nil. ok is false when existing holds no hook but
// AgentShield's, so there is nothing to keep. Only hooks are kept: any other
// top-level key goes, so a "disableAllHooks" does not survive a re-run of
// setup. Without a replacement it does: the user's hooks were off, and
// removing ours must not turn them on. existing is a file isAgentShieldCopilotHookFile accepts.
func withUserCopilotHooks(existing []byte, replacement map[string]interface{}) (doc map[string]interface{}, ok bool) {
	var file struct {
		Hooks           map[string][]map[string]interface{} `json:"hooks"`
		DisableAllHooks interface{}                         `json:"disableAllHooks"`
	}
	dec := json.NewDecoder(bytes.NewReader(stripUTF8BOM(existing)))
	dec.UseNumber() // a user's number is written back as it was
	if err := dec.Decode(&file); err != nil {
		return nil, false
	}
	var kept []map[string]interface{}
	placed := replacement == nil
	for _, entry := range file.Hooks["PreToolUse"] {
		switch {
		case !isAgentShieldCopilotEntry(entry):
			kept, ok = append(kept, entry), true
		case !placed:
			kept, placed = append(kept, replacement), true
		}
	}
	file.Hooks["PreToolUse"] = kept
	for event, entries := range file.Hooks {
		switch {
		case len(entries) == 0:
			delete(file.Hooks, event)
		case event != "PreToolUse":
			ok = true
		}
	}
	doc = map[string]interface{}{"version": 1, "hooks": file.Hooks}
	if off, _ := file.DisableAllHooks.(bool); off && replacement == nil {
		doc["disableAllHooks"] = true
	}
	return doc, ok
}

// copilotHookFileJSON is doc as setup writes it. On Windows the command's `&`
// stays readable instead of becoming \u0026; elsewhere the bytes are what
// setup always wrote.
func copilotHookFileJSON(doc map[string]interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(setupGOOS != "windows")
	err := enc.Encode(doc)
	return buf.Bytes(), err
}

func setupCopilotCLICommand(cmd *cobra.Command, args []string) error {
	home, err := setupHome()
	if err != nil {
		return err
	}
	path := copilotHookFilePath(home)

	if disableFlag {
		if err := enterprise.CheckDisableAllowed(); err != nil {
			return err
		}
		return disableCopilotCLIHook(path)
	}

	fmt.Println("═══════════════════════════════════════════════════════")
	fmt.Println("  AgentShield + GitHub Copilot CLI (PreToolUse Hook)")
	fmt.Println("═══════════════════════════════════════════════════════")
	fmt.Println()

	binPath := resolveAgentShieldPath()
	doc := copilotHookFile(binPath)
	existing, readErr := os.ReadFile(path)
	ours := false
	if readErr == nil {
		if ours, _ = isAgentShieldCopilotHookFile(path); ours {
			if merged, ok := withUserCopilotHooks(existing, copilotHookEntry(binPath)); ok {
				doc = merged
			}
		}
	}
	want, err := copilotHookFileJSON(doc)
	if err != nil {
		return err
	}

	switch {
	case readErr == nil && string(existing) == string(want):
		fmt.Printf("✅ Copilot CLI hook already configured: %s\n", path)
		fmt.Println()
		fmt.Println("To disable: agentshield setup copilot-cli --disable")
		return nil
	case readErr == nil && !ours:
		return fmt.Errorf("%s exists and was not written by AgentShield; move it aside and re-run", path)
	case readErr != nil && !errors.Is(readErr, fs.ErrNotExist):
		return fmt.Errorf("reading %s: %w", path, readErr)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("failed to create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, want, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	fmt.Printf("✅ PreToolUse hook installed: %s\n", path)
	fmt.Println()
	fmt.Println("How it works:")
	fmt.Println("  1. Copilot CLI is about to run a tool (shell, file read/edit, MCP, …)")
	fmt.Println("  2. The PreToolUse hook calls `agentshield hook`")
	fmt.Println("  3. Shell commands go through the analyzer pipeline; other tools through MCP policy")
	fmt.Println("  4. If BLOCK (enforce mode): Copilot denies the call and shows the agent the reason")
	fmt.Println("  5. If ALLOW/AUDIT: the tool runs normally")
	fmt.Println()
	fmt.Println("Applies to new Copilot CLI sessions. To disable: agentshield setup copilot-cli --disable")
	fmt.Println()
	printStatus()
	return nil
}

func disableCopilotCLIHook(path string) error {
	ours, err := isAgentShieldCopilotHookFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fmt.Println("Copilot CLI hook not installed — nothing to remove.")
		return nil
	case err != nil:
		return fmt.Errorf("reading %s: %w", path, err)
	case !ours:
		return fmt.Errorf("%s was not written by AgentShield; leaving it in place", path)
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if doc, ok := withUserCopilotHooks(existing, nil); ok {
		rest, err := copilotHookFileJSON(doc)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, rest, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", path, err)
		}
		fmt.Printf("✅ Copilot CLI hook removed from %s; the other hooks in that file are kept\n", path)
		fmt.Println("To re-enable, first move them to another file in the same folder, then run: agentshield setup copilot-cli")
		return nil
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("removing %s: %w", path, err)
	}
	fmt.Printf("✅ Copilot CLI hook removed: %s\n", path)
	fmt.Println("Re-enable anytime with: agentshield setup copilot-cli")
	return nil
}
