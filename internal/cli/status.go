package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/auth"
	"github.com/AI-AgentLens/agentshield/internal/config"
	"github.com/AI-AgentLens/agentshield/internal/homedir"
	"github.com/AI-AgentLens/agentshield/internal/hookentry"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/safefile"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show AgentShield status — hooks, MCP proxies, policy, audit log",
	Long: `Check whether AgentShield is active: which IDE hooks are installed,
which MCP servers are proxied, and whether policy and audit files exist.

  agentshield status`,
	RunE: statusCommand,
}

func init() {
	rootCmd.AddCommand(statusCmd)
}

func statusCommand(cmd *cobra.Command, args []string) error {
	cfg, _ := config.Load(policyPath, logPath, mode)

	fmt.Println("═══════════════════════════════════════════════════════")
	fmt.Println("  AgentShield Status")
	fmt.Println("═══════════════════════════════════════════════════════")
	fmt.Println()

	// 1. Binary
	binPath, err := os.Executable()
	if err != nil {
		binPath = "unknown"
	}
	fmt.Printf("  Binary:    %s (%s)\n", binPath, Version)

	// 2. Config directory
	configDir := "~/.agentshield"
	if cfg != nil {
		configDir = cfg.ConfigDir
	}
	fmt.Printf("  Config:    %s\n", configDir)
	fmt.Printf("  Mode:      %s\n", modeSummary(cfg))

	// 3. Login state
	creds, _ := auth.Load()
	if creds != nil && creds.Token != "" {
		fmt.Printf("  Logged in: %s (%s)\n", creds.User.Email, creds.Server)
		if line := signInExpiryLine(creds, time.Now()); line != "" {
			fmt.Println(line)
		}
		if isHeartbeatRunning() {
			fmt.Printf("  Heartbeat: running\n")
		} else {
			fmt.Printf("  Heartbeat: stopped — run 'agentshield login' to restart\n")
		}
	} else {
		fmt.Printf("  Logged in: no — run 'agentshield login'\n")
	}
	fmt.Println()

	// 3. IDE Shell Hooks
	fmt.Println("─── Shell Command Hooks ────────────────────────────────")
	home, _ := homedir.Dir() // not $HOME: Windows sets none (#4717)
	checkShellHook("Windsurf", filepath.Join(home, ".codeium", "windsurf", "hooks.json"), hookentry.WindsurfHookFile)
	checkCursorHook(filepath.Join(home, ".cursor", "hooks.json"))
	checkClaudeCodeHook(claudeSettingsPath(home), managedSetupPath())
	checkHookFile("Codex", codexHooksPath(home), hookentry.CodexHookFile.Present)
	checkHookFile("Gemini CLI", geminiSettingsPath(home), hookentry.GeminiCLIHookFile.Present)
	checkHookFile("Copilot CLI", copilotHookFilePath(home), hookentry.CopilotCLIHookFile.Present)
	checkOpenClawHook()
	fmt.Println()

	// 4. MCP Proxy
	fmt.Println("─── MCP Proxy ─────────────────────────────────────────")
	checkMCPProxy("Cursor MCP", filepath.Join(home, ".cursor", "mcp.json"))
	claudeConfigPath := claudeDesktopConfigPath()
	if claudeConfigPath != "" {
		checkMCPProxy("Claude Desktop", claudeConfigPath)
	}
	fmt.Println()

	// 5. Policy
	fmt.Println("─── Policy ────────────────────────────────────────────")
	checkShellPolicyFile(policyPathOrDefault(cfg))
	mcpPolPath := ""
	if cfg != nil {
		mcpPolPath = filepath.Join(cfg.ConfigDir, mcp.DefaultMCPPolicyFile)
	}
	checkPolicyFile("MCP policy", mcpPolPath)

	// Policy packs — report embedded + disk separately so users can tell at a
	// glance whether they're relying on the built-in baseline or have extra
	// packs installed (e.g. premium from SaaS, custom user packs).
	if cfg != nil {
		base := policy.DefaultPolicy()
		_, embeddedInfos, _ := policy.LoadEmbeddedShellPacks(base)
		packsDir := filepath.Join(cfg.ConfigDir, "packs")
		_, diskInfos, err := policy.LoadPacks(packsDir, base)

		enabledEmbedded := 0
		for _, info := range embeddedInfos {
			if info.Enabled {
				enabledEmbedded++
			}
		}
		enabledDisk := 0
		if err == nil {
			for _, info := range diskInfos {
				if info.Enabled {
					enabledDisk++
				}
			}
		}

		totalInfos := len(embeddedInfos) + len(diskInfos)
		if totalInfos > 0 {
			fmt.Printf("  ✅ Policy packs: %d embedded (%d enabled), %d on disk (%d enabled)\n",
				len(embeddedInfos), enabledEmbedded, len(diskInfos), enabledDisk)
		} else {
			fmt.Println("  ⚠  No policy packs available")
		}

		if ids := uncategorizedRules(policyPathOrDefault(cfg), packsDir); len(ids) > 0 {
			fmt.Printf("  ⚠  %d rule(s) name no taxonomy node, so their records map to no compliance control: %s\n",
				len(ids), listSome(ids, 5))
		}
	}
	fmt.Println()

	// 6. Audit log
	fmt.Println("─── Audit Log ─────────────────────────────────────────")
	auditPath := ""
	if cfg != nil {
		auditPath = cfg.LogPath
	}
	checkAuditLog(auditPath)
	for _, line := range []string{uploadGapLine(auditQueueDir()), uploadWaitingLine(auditQueueDir()), uploadSetAsideLine(auditQueueDir())} {
		if line != "" {
			fmt.Println(line)
		}
	}
	fmt.Println()

	return nil
}

// signInExpiryLine names the day the stored sign-in expires, from seven days
// before, and says so once it has; otherwise "". It is the token's own claim,
// shown and never acted on: whether the sign-in works is the server's answer.
func signInExpiryLine(creds *auth.Credentials, now time.Time) string {
	exp, ok := creds.TokenExpiry()
	if !ok || exp.Sub(now) > 7*24*time.Hour {
		return ""
	}
	day := exp.Local().Format("2006-01-02")
	if !now.Before(exp) {
		return fmt.Sprintf("  ⚠  Sign-in expired on %s: events wait on this machine until you run 'agentshield login'", day)
	}
	return fmt.Sprintf("  ⚠  Sign-in expires on %s: run 'agentshield login' when it has", day)
}

// uploadGapLine says how many audit events this machine never uploaded because
// the upload queue had no room, or "" when there are none. The queue has counted
// them since #4467 and nothing read the count, so a hole in the SaaS record was
// invisible (#5301).
func uploadGapLine(queueDir string) string {
	n := readAuditState(queueDir).Dropped
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf("  ⚠  %d event(s) were never uploaded: the upload queue was full, as it gets when the server is unreachable for long. "+
		"They were written to the local audit log only", n)
}

// uploadWaitingLine says that uploads are failing now, while the events can
// still be saved, or "" when the last attempt worked or nothing waits. Both
// losses of #5301 began as a rejected login that nothing reported: `status`
// prints "Logged in" for as long as a token is on disk, accepted or not.
func uploadWaitingLine(queueDir string) string {
	s := readAuditState(queueDir)
	st, err := os.Lstat(filepath.Join(queueDir, auditQueueFileName))
	if err != nil || s.Failures <= 0 {
		return ""
	}
	waiting := st.Size()
	if s.Cursor > 0 && s.Cursor <= waiting {
		waiting -= s.Cursor
	}
	if waiting == 0 {
		return ""
	}
	const mb = 1 << 20
	return fmt.Sprintf("  ⚠  Uploads are failing: %d attempt(s) in a row, %.1f MB of events waiting. Past %.0f MB only blocked actions are still queued, past %.0f MB nothing is. %s",
		s.Failures, float64(waiting)/mb, float64(auditQueueLimit(false))/mb, float64(auditQueueLimit(true))/mb, uploadFailureAdvice(s.LastStatus))
}

// uploadFailureAdvice says what the last failed upload calls for. A server that
// answers 5xx has refused nobody: telling its users to sign in again sent them
// after the wrong fault on 2026-12-31, when half the service was down.
func uploadFailureAdvice(status int) string {
	switch {
	case status == http.StatusUnauthorized:
		return "The server no longer accepts your sign-in (401): run 'agentshield login'"
	case status >= 500:
		return fmt.Sprintf("The server answers %d: the fault is on its side, and a new sign-in does not help. Uploads go on by themselves once it works", status)
	case status == auditNoAnswer:
		return "The server did not answer: check this machine's connection to it. Uploads go on by themselves once it works"
	default: // not recorded (an older version wrote the state), or an unusual answer
		return "If the server is reachable, your sign-in has probably expired: run 'agentshield login'"
	}
}

// uploadSetAsideLine says how many queue lines the uploader gave up on and
// why, or "" when there are none. The reasons are in dead.jsonl until that is
// full; after that a line is only counted (dead_dropped), and its reason is
// not known.
func uploadSetAsideLine(queueDir string) string {
	path := filepath.Join(queueDir, auditDeadFileName)
	var refused, otherAccount, unreadable int64
	if f, err := openRegularNoFollow(path, os.O_RDONLY, 0); err == nil {
		data, _ := io.ReadAll(io.LimitReader(f, auditDeadMaxBytes))
		_ = f.Close()
		for _, line := range bytes.Split(data, []byte{'\n'}) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var rec struct {
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(line, &rec)
			switch {
			case rec.Reason == deadOtherAccount:
				otherAccount++
			case strings.HasPrefix(rec.Reason, deadRefused):
				refused++
			default:
				unreadable++
			}
		}
	}
	notKept := readAuditState(queueDir).DeadDropped
	var why []string
	for _, c := range []struct {
		n    int64
		what string
	}{
		{refused, "refused by the server or a proxy in front of it"},
		{otherAccount, "recorded under another account than the one logged in"},
		{unreadable, "damaged or not readable by this version"},
		{notKept, "not kept because that file was full"},
	} {
		if c.n > 0 {
			why = append(why, fmt.Sprintf("%d %s", c.n, c.what))
		}
	}
	if len(why) == 0 {
		return ""
	}
	return fmt.Sprintf("  ⚠  %d event(s) were set aside and will not be uploaded: %s. See %s",
		refused+otherAccount+unreadable+notKept, strings.Join(why, "; "), path)
}

// uncategorizedRules returns the ids of the user's own rules that name no
// taxonomy node: every rule in the local policy file, plus on-disk pack rules
// with the documented "co-" (company custom) id prefix. Such a rule still
// enforces, but its audit records map to no compliance control. Shipped rules
// are left out because the user can't change them, and ALLOW rules because an
// allow is not evidence. The policy file is read as written: policy.Load would
// merge in the built-in default rules.
func uncategorizedRules(policyFile, packsDir string) []string {
	var ids []string
	add := func(rules []policy.Rule, ownOnly bool) {
		for _, r := range rules {
			if r.Taxonomy != "" || r.Decision == policy.DecisionAllow {
				continue
			}
			if ownOnly && !strings.HasPrefix(r.ID, "co-") {
				continue
			}
			ids = append(ids, r.ID)
		}
	}
	if data, err := safefile.ReadFile(policyFile); err == nil {
		var user policy.Policy
		if yaml.Unmarshal(data, &user) == nil {
			add(user.Rules, false)
		}
	}
	if packs, _, err := policy.LoadPacks(packsDir, &policy.Policy{}); err == nil && packs != nil {
		add(packs.Rules, true)
	}
	return ids
}

// listSome joins up to n items and says how many more there are.
func listSome(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

// checkShellHook reports one hook file as active when file.Present accepts
// it: on Windows the full-path command must sit where file says the hooks
// are, and name a program that is a file (#5072 pass 2).
func checkShellHook(name, hooksPath string, file hookentry.HookFile) {
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		fmt.Printf("  ⬚  %s: not configured\n", name)
		return
	}
	if file.Present(data) {
		fmt.Printf("  ✅ %s: hook active (%s)\n", name, hooksPath)
	} else {
		fmt.Printf("  ⬚  %s: hooks.json exists but no AgentShield hook\n", name)
	}
}

// checkCursorHook is checkShellHook plus Cursor's own check of the file.
// Cursor ignores a hooks.json without a numeric "version", so an AgentShield
// entry in such a file is not an active hook (#5113). Before this check,
// status reported that file as ✅ while no command was evaluated.
func checkCursorHook(hooksPath string) {
	data, err := os.ReadFile(hooksPath)
	// The raw text counts here: a file Cursor cannot parse holds no hook, and
	// its reason says more than "no AgentShield hook" (#5184).
	if err == nil && (hookentry.CursorHookFile.Present(data) || bytes.Contains(data, []byte(hookentry.HookCommand))) {
		if problem := hookentry.CursorConfigProblem(data); problem != "" {
			fmt.Printf("  ⚠  Cursor: hook NOT active: Cursor ignores %s (%s). Fix: agentshield setup cursor\n", hooksPath, problem)
			return
		}
	}
	checkShellHook("Cursor", hooksPath, hookentry.CursorHookFile)
}

// checkHookFile reports one of the hook files #5084 added to status, in the
// three states checkShellHook has. The "exists" line names the file by its
// own base name, because not every one is a hooks.json.
//
// "hook active" means present finds AgentShield's entry in the file, by the
// test the watchdog reports with: on Windows the command must also name a
// program that is a file. It says what the file holds. It does not say the
// harness has loaded the file, or that a command was evaluated.
func checkHookFile(name, path string, present func([]byte) bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("  ⬚  %s: not configured\n", name)
		return
	}
	if present(data) {
		fmt.Printf("  ✅ %s: hook active (%s)\n", name, path)
		return
	}
	fmt.Printf("  ⬚  %s: %s exists but no AgentShield hook\n", name, filepath.Base(path))
}

// checkClaudeCodeHook reports Claude Code's PreToolUse hook. Claude Code
// takes it from the user's settings.json (setup claude-code) and from the
// machine's managed settings (setup claude-code --write-managed), so a host
// whose only hook is in the managed file is not "not configured". Both files
// are read with the watchdog's reporter. A settings file that does not parse
// holds no hook this can vouch for, and is reported as holding none.
func checkClaudeCodeHook(settingsPath, managedPath string) {
	present := func(data []byte) bool {
		ok, err := hookentry.SettingsHasPreToolUseHook(data)
		return err == nil && ok
	}
	if data, err := os.ReadFile(settingsPath); err != nil || !present(data) {
		if managed, err := os.ReadFile(managedPath); err == nil && present(managed) {
			fmt.Printf("  ✅ Claude Code: hook active (managed settings: %s)\n", managedPath)
			return
		}
	}
	checkHookFile("Claude Code", settingsPath, present)
}

func checkOpenClawHook() {
	home, _ := homedir.Dir()
	hookDir := filepath.Join(home, ".openclaw", "hooks", "agentshield")
	handlerPath := filepath.Join(hookDir, "handler.ts")
	if _, err := os.Stat(handlerPath); err == nil {
		// Not ✅: the hook only injects a bootstrap instruction. No OpenClaw
		// tool call reaches `agentshield hook`, so nothing is evaluated (#4582).
		fmt.Printf("  ⚠  OpenClaw: bootstrap instruction only — commands are NOT evaluated (%s)\n", hookDir)
	} else {
		fmt.Printf("  ⬚  OpenClaw: not configured\n")
	}
}

func checkMCPProxy(name, configPath string) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Printf("  ⬚  %s: no config found\n", name)
		return
	}

	if !strings.Contains(string(data), "agentshield") {
		// Count servers
		var configMap map[string]interface{}
		if err := json.Unmarshal(stripUTF8BOM(data), &configMap); err == nil {
			if servers, ok := configMap["mcpServers"].(map[string]interface{}); ok {
				fmt.Printf("  ⚠  %s: %d server(s) NOT proxied (%s)\n", name, len(servers), configPath)
				return
			}
		}
		fmt.Printf("  ⬚  %s: config exists but not proxied\n", name)
		return
	}

	// Count proxied vs total servers
	var configMap map[string]interface{}
	if err := json.Unmarshal(stripUTF8BOM(data), &configMap); err != nil {
		fmt.Printf("  ✅ %s: proxied (%s)\n", name, configPath)
		return
	}

	servers, ok := configMap["mcpServers"].(map[string]interface{})
	if !ok {
		fmt.Printf("  ✅ %s: proxied (%s)\n", name, configPath)
		return
	}

	proxied := proxiedServerCount(servers)
	if proxied == len(servers) {
		fmt.Printf("  ✅ %s: %d/%d server(s) proxied (%s)\n", name, proxied, len(servers), configPath)
	} else {
		fmt.Printf("  ⚠  %s: %d/%d server(s) proxied (%s)\n", name, proxied, len(servers), configPath)
	}
}

// proxiedServerCount counts the stdio servers whose command is the agentshield
// binary. setup mcp writes its absolute path, agentshield.exe on Windows, so a
// bare-name comparison reported every wrapped server as unprotected (#4717).
func proxiedServerCount(servers map[string]interface{}) int {
	proxied := 0
	for _, v := range servers {
		serverMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		command, _ := serverMap["command"].(string)
		if hookentry.IsProgram(command) {
			proxied++
		}
	}
	return proxied
}

// checkShellPolicyFile is checkPolicyFile plus the parse scan and check do: a
// policy.yaml that exists but cannot be read makes the hook decide every
// command as AUDIT (agentshield-eval-error, #4393), so status must not show a
// tick for it (#4739). Reporting only; no decision changes.
func checkShellPolicyFile(path string) {
	if path != "" {
		if _, statErr := os.Stat(path); statErr == nil {
			if _, err := policy.Load(path); err != nil {
				fmt.Printf("  ❌ Shell policy: %s is not a valid AgentShield policy: %v\n", path, err)
				fmt.Println("     The hook decides every command as AUDIT (agentshield-eval-error) until it is fixed.")
				fmt.Println("     If you did not write this file, delete it to use the built-in rules.")
				return
			}
		}
	}
	checkPolicyFile("Shell policy", path)
}

func checkPolicyFile(name, path string) {
	if path == "" {
		fmt.Printf("  ⬚  %s: using built-in defaults\n", name)
		return
	}
	if _, err := os.Stat(path); err == nil {
		fmt.Printf("  ✅ %s: %s\n", name, path)
	} else {
		fmt.Printf("  ⬚  %s: using built-in defaults (no custom file)\n", name)
	}
}

func checkAuditLog(path string) {
	if path == "" {
		fmt.Println("  ⬚  No audit log path configured")
		return
	}

	info, err := os.Stat(path)
	if err != nil {
		fmt.Printf("  ⬚  %s (not yet created — will start on first event)\n", path)
		return
	}

	sizeKB := info.Size() / 1024
	if sizeKB == 0 {
		fmt.Printf("  ✅ %s (<1 KB)\n", path)
	} else {
		fmt.Printf("  ✅ %s (%d KB)\n", path, sizeKB)
	}
}

func policyPathOrDefault(cfg *config.Config) string {
	if cfg != nil {
		return cfg.PolicyPath
	}
	return ""
}

func claudeDesktopConfigPath() string {
	home, _ := homedir.Dir()
	candidates := []string{
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".config", "claude", "claude_desktop_config.json"),
	}
	candidates = append(candidates, windowsClaudeDesktopConfigs(home)...)
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}
