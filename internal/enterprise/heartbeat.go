package enterprise

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

// RevocationReason is the value the server sends in the response body
// when it genuinely wants this agent to shut down and delete its credentials.
// Any 403 response without this marker is treated as a transient failure
// (bad token, middlebox, server hiccup) rather than an intentional revocation.
const RevocationReason = "agent_revoked"

// revocationResponse is the expected shape of a 403 body when the server
// wants to revoke an agent. Extra fields are ignored.
type revocationResponse struct {
	Reason string `json:"reason"`
}

// isRevocationResponse returns true only when the 403 response body contains
// an explicit {"reason": "agent_revoked"} marker. Any other 403 — including
// empty body, malformed JSON, or different reason — is treated as transient
// and the agent continues running so the next heartbeat can retry.
//
// This is a fail-safe default: we only self-destruct on positive confirmation,
// never on ambiguity. Silent auth failures at a middlebox must not cause
// AgentShield to delete its own credentials.
func isRevocationResponse(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var r revocationResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return false
	}
	return r.Reason == RevocationReason
}

// heartbeatPayload matches the server's heartbeat.Heartbeat struct.
type heartbeatPayload struct {
	Hostname        string   `json:"hostname"`
	MachineID       string   `json:"machine_id,omitempty"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	AgentVersion    string   `json:"agent_version"`
	Mode            string   `json:"mode"`
	CPUPercent      float64  `json:"cpu_percent"`
	MemoryMB        int      `json:"memory_mb"`
	RulesLoaded     int      `json:"rules_loaded"`
	CommandsAudited int      `json:"commands_audited"`
	CommandsBlocked int      `json:"commands_blocked"`
	UptimeSeconds   int      `json:"uptime_seconds"`
	Hooks           []string `json:"hooks,omitempty"`
}

// HeartbeatStats tracks command counters that the heartbeat sender reports.
// Callers should use atomic operations to update these.
var HeartbeatStats struct {
	CommandsAudited atomic.Int64
	CommandsBlocked atomic.Int64
}

// AgentVersion is set by the CLI package at startup to avoid import cycles.
var AgentVersion = "unknown"

// RulesLoaded reports how many rules the running install actually enforces —
// shell + MCP, embedded + disk — and is set by the CLI package at startup
// (internal/cli countLoadedRules), which owns the loaders. This package cannot
// import them: internal/mcp depends on internal/enterprise.
//
// Until 2026-09-28 the heartbeat sent the number of YAML FILES in
// ~/.agentshield/packs (about 9 on a real install) under the name
// rules_loaded, so the SaaS fleet view showed every agent enforcing "9 rules".
// A nil RulesLoaded reports 0, which is at least honestly wrong rather than
// plausibly wrong.
var RulesLoaded func() int

var processStart = time.Now()

// RunHeartbeat runs the heartbeat loop. onRevoked is what to do when the server
// says this agent was revoked (deleted in the dashboard); the loop then ends.
// The caller passes it because only the caller knows whose token cfg holds
// (#5604). nil means the token is not the user's sign-in: the revocation is
// logged and the next interval tries again.
func RunHeartbeat(cfg *HeartbeatConf, configDir string, onRevoked func()) {
	if cfg == nil || cfg.URL == "" || cfg.Token == "" {
		fmt.Fprintf(os.Stderr, "[AgentShield] heartbeat: missing url or token, skipping\n")
		return
	}

	interval := 900 // 15 minutes
	if cfg.IntervalSeconds > 0 {
		interval = cfg.IntervalSeconds
	}

	client := &http.Client{Timeout: 10 * time.Second}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	fmt.Fprintf(os.Stderr, "[AgentShield] heartbeat: started (interval: %ds, url: %s)\n", interval, cfg.URL)

	heartbeatLoop(ticker.C, func() bool { return sendHeartbeat(client, cfg, configDir) }, onRevoked)
}

// heartbeatLoop sends at once and then on every tick. send reports whether the
// server revoked this agent.
func heartbeatLoop(ticks <-chan time.Time, send func() bool, onRevoked func()) {
	for {
		if send() && onRevoked != nil {
			onRevoked()
			return
		}
		if _, ok := <-ticks; !ok {
			return
		}
	}
}

// sendHeartbeat sends a single heartbeat. Returns true if the server says this
// agent has been revoked (deleted from the dashboard).
func sendHeartbeat(client *http.Client, cfg *HeartbeatConf, configDir string) bool {
	hostname := StableHostname()

	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	payload := heartbeatPayload{
		Hostname:        hostname,
		MachineID:       MachineID(),
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		AgentVersion:    AgentVersion,
		Mode:            "managed",
		CPUPercent:      0, // Go doesn't expose CPU% easily; leave at 0
		MemoryMB:        int(memStats.Sys / 1024 / 1024),
		RulesLoaded:     rulesLoaded(),
		CommandsAudited: int(HeartbeatStats.CommandsAudited.Load()),
		CommandsBlocked: int(HeartbeatStats.CommandsBlocked.Load()),
		UptimeSeconds:   int(time.Since(processStart).Seconds()),
		Hooks:           DetectHooks(),
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}

	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequest("POST", cfg.URL, bytes.NewReader(data))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+cfg.Token)

		resp, err := client.Do(req)
		if err != nil {
			if attempt == 0 {
				continue
			}
			fmt.Fprintf(os.Stderr, "[AgentShield] heartbeat: send failed: %v\n", err)
			return false
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		// 403: only treat as revocation when the body carries the
		// explicit agent_revoked marker. A bare 403 (expired token,
		// middlebox, server misconfig) is treated as a transient
		// failure to avoid self-DoS on intermittent networks.
		if resp.StatusCode == http.StatusForbidden {
			if isRevocationResponse(body) {
				fmt.Fprintf(os.Stderr, "[AgentShield] heartbeat: agent revoked by server\n")
				return true
			}
			fmt.Fprintf(os.Stderr, "[AgentShield] heartbeat: 403 without revocation marker — treating as transient, will retry next interval\n")
			return false
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return false
		}
		if attempt == 1 {
			fmt.Fprintf(os.Stderr, "[AgentShield] heartbeat: server returned %d\n", resp.StatusCode)
		}
	}
	return false
}

// ForgetSignInAndExit is the revocation of a login install: its heartbeat uses
// the user's own sign-in. It removes that sign-in and ends the process. launchd
// restarts it, and connect then stops with "not logged in".
//
// Never use it for a heartbeat that ran on managed.json's token (#5604): the
// sign-in it deletes is a different one, which uploads the audit events, and the
// exit also stops the watchdog and the policy sync of the same process.
func ForgetSignInAndExit() {
	fmt.Fprintf(os.Stderr, "[AgentShield] agent was revoked from dashboard — removing credentials and stopping\n")
	home, _ := os.UserHomeDir()
	_ = os.Remove(filepath.Join(home, ".agentshield", "credentials.json"))
	_ = os.Remove(filepath.Join(home, ".agentshield", "last_heartbeat"))
	exitProcess(0)
}

// exitProcess is os.Exit, replaced in tests.
var exitProcess = os.Exit

// DetectHooks checks which IDE hooks are configured.
func DetectHooks() []string {
	homeDir, _ := os.UserHomeDir()
	var hooks []string

	// Claude Code
	claudeSettings := filepath.Join(homeDir, ".claude", "settings.json")
	if data, err := os.ReadFile(claudeSettings); err == nil && strings.Contains(string(data), "agentshield") {
		hooks = append(hooks, "claude-code")
	}

	// Gemini CLI
	geminiSettings := filepath.Join(homeDir, ".gemini", "settings.json")
	if data, err := os.ReadFile(geminiSettings); err == nil && strings.Contains(string(data), "agentshield") {
		hooks = append(hooks, "gemini-cli")
	}

	// Windsurf
	windsurfHooks := filepath.Join(homeDir, ".codeium", "windsurf", "hooks.json")
	if data, err := os.ReadFile(windsurfHooks); err == nil && strings.Contains(string(data), "agentshield") {
		hooks = append(hooks, "windsurf")
	}

	// Cursor
	cursorHooks := filepath.Join(homeDir, ".cursor", "hooks.json")
	if data, err := os.ReadFile(cursorHooks); err == nil && strings.Contains(string(data), "agentshield") {
		hooks = append(hooks, "cursor")
	}

	return hooks
}

// rulesLoaded calls RulesLoaded when the CLI has wired it, else reports 0.
func rulesLoaded() int {
	if RulesLoaded == nil {
		return 0
	}
	return RulesLoaded()
}
