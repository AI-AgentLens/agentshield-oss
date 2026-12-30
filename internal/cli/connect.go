package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/auth"
	"github.com/AI-AgentLens/agentshield/internal/config"
	"github.com/AI-AgentLens/agentshield/internal/enterprise"
	"github.com/spf13/cobra"
)

var connectCmd = &cobra.Command{
	Use:   "connect",
	Short: "Connect to AI Agent Lens for heartbeat, policy sync, and watchdog",
	Long: `Start the managed agent daemon that:
  - Sends heartbeat telemetry to AI Agent Lens (CPU, memory, rules, commands)
  - Syncs policy updates from the server
  - Runs watchdog tamper detection checks

Requires managed mode (managed.json with heartbeat and/or policy_sync configured).

  agentshield connect`,
	RunE: connectCommand,
}

func init() {
	rootCmd.AddCommand(connectCmd)
}

// connectConfig returns what connect runs with, and what a revoked heartbeat
// does. managed.json carries its own heartbeat token, so a revocation there says
// nothing about the user's sign-in: nil, and connect keeps running (#5604).
// Without managed.json the heartbeat is the sign-in, and is forgotten with it.
func connectConfig(out io.Writer) (*enterprise.ManagedConfig, func(), error) {
	if managed := enterprise.LoadManagedConfig(); managed != nil && managed.Managed {
		return managed, nil, nil
	}
	creds, _ := auth.Load()
	if creds == nil || creds.Token == "" {
		return nil, nil, fmt.Errorf("connect requires either managed mode (managed.json) or login credentials — run 'agentshield login' first")
	}
	_, _ = fmt.Fprintf(out, "[AgentShield] connect: using login credentials for %s\n", creds.User.Email)
	return &enterprise.ManagedConfig{
		Managed: true,
		Heartbeat: &enterprise.HeartbeatConf{
			URL:   creds.Server + "/api/heartbeat",
			Token: creds.Token,
		},
	}, enterprise.ForgetSignInAndExit, nil
}

// connectParts reports which parts connect can run, and an error when there are
// none. A heartbeat or policy sync with a URL and no token returns at once:
// counted as running, it left connect waiting on nothing, and Go ended it as a
// deadlock (#5618).
func connectParts(cfg *enterprise.ManagedConfig) (heartbeat, policySync, watchdog bool, err error) {
	var noToken []string
	runs := func(name, url, token string) bool {
		if url != "" && token == "" {
			noToken = append(noToken, name)
		}
		return url != "" && token != ""
	}
	if hb := cfg.Heartbeat; hb != nil {
		heartbeat = runs("heartbeat", hb.URL, hb.Token)
	}
	if ps := cfg.PolicySync; ps != nil {
		policySync = runs("policy_sync", ps.URL, ps.Token)
	}
	watchdog = cfg.Watchdog != nil
	switch {
	case heartbeat || policySync || watchdog:
		return heartbeat, policySync, watchdog, nil
	case len(noToken) > 0:
		return false, false, false, fmt.Errorf("managed.json has a url and no token for %s: connect has nothing to run", strings.Join(noToken, " and "))
	default:
		return false, false, false, fmt.Errorf("no heartbeat, policy_sync, or watchdog configured in managed.json")
	}
}

func connectCommand(cmd *cobra.Command, args []string) error {
	managedCfg, onRevoked, err := connectConfig(cmd.OutOrStderr())
	if err != nil {
		return err
	}

	cfg, err := config.Load(policyPath, logPath, mode)
	if err != nil {
		return fmt.Errorf("config load failed: %w", err)
	}

	hasHeartbeat, hasPolicySync, hasWatchdog, err := connectParts(managedCfg)
	if err != nil {
		return err
	}

	// Pass version to enterprise package to avoid import cycle
	enterprise.AgentVersion = Version
	// Same cycle for the rule count: the loaders live on this side.
	enterprise.RulesLoaded = func() int { return countLoadedRules(cfg) }

	_, _ = fmt.Fprintf(cmd.OutOrStderr(), "[AgentShield] connect: starting managed agent daemon\n")

	// Launch heartbeat in background goroutine
	if hasHeartbeat {
		go enterprise.RunHeartbeat(managedCfg.Heartbeat, cfg.ConfigDir, onRevoked)
	}

	// Launch policy sync in background goroutine
	if hasPolicySync {
		go enterprise.RunPolicySync(managedCfg.PolicySync, cfg.ConfigDir)
	}

	// Run watchdog in foreground (blocks forever)
	if hasWatchdog {
		enterprise.RunWatchdog(managedCfg, cfg.ConfigDir)
	} else {
		// Block forever if only heartbeat/policy sync
		select {}
	}

	return nil
}
