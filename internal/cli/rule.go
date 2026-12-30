package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/config"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// agentshield rule manages the user's local rule preferences in
// ~/.agentshield/policy.yaml. The first surface is `disable` / `allow` for
// false-positive triage — when a rule fires on a command the user trusts,
// the BLOCK output suggests the disable command and this is what runs it.
//
// Managed mode (~/.agentshield/managed.json: managed: true) refuses these
// mutations so an enterprise admin's policy can't be subverted by the user
// or by prompt injection asking the agent to "just disable that rule."

var ruleCmd = &cobra.Command{
	Use:   "rule",
	Short: "Manage local rule preferences (disable, allow, enforce, unenforce, list)",
	Long: `Manage local rule preferences in ~/.agentshield/policy.yaml.

disable/allow edit disable_rules: a disabled rule never fires.
enforce/unenforce edit enforce_rules: in audit-only mode a BLOCK an enforced
rule decides still blocks instead of being recorded as AUDIT. Enforce mode
ignores enforce_rules.

Examples:
  agentshield rule disable   cred-block-ssh-key-read
  agentshield rule allow     cred-block-ssh-key-read
  agentshield rule enforce   cred-block-ssh-key-read
  agentshield rule unenforce cred-block-ssh-key-read
  agentshield rule list`,
}

var ruleEnforceCmd = &cobra.Command{
	Use:   "enforce <rule-id>",
	Short: "Keep a rule's BLOCK in audit-only mode (writes enforce_rules in ~/.agentshield/policy.yaml)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return ruleMutate(cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], ruleOpEnforce)
	},
}

var ruleUnenforceCmd = &cobra.Command{
	Use:   "unenforce <rule-id>",
	Short: "Remove a rule from enforce_rules: audit-only mode records its BLOCK as AUDIT again",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return ruleMutate(cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], ruleOpUnenforce)
	},
}

var ruleDisableCmd = &cobra.Command{
	Use:   "disable <rule-id>",
	Short: "Disable a rule by ID (writes to ~/.agentshield/policy.yaml)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return ruleMutate(cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], ruleOpDisable)
	},
}

var ruleAllowCmd = &cobra.Command{
	Use:   "allow <rule-id>",
	Short: "Re-enable a previously disabled rule",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return ruleMutate(cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], ruleOpAllow)
	},
}

var ruleListCmd = &cobra.Command{
	Use:   "list",
	Short: "List rules currently disabled, and enforced in audit-only mode, in the user policy",
	RunE: func(cmd *cobra.Command, args []string) error {
		return ruleList(cmd.OutOrStdout())
	},
}

func init() {
	ruleCmd.AddCommand(ruleDisableCmd)
	ruleCmd.AddCommand(ruleAllowCmd)
	ruleCmd.AddCommand(ruleEnforceCmd)
	ruleCmd.AddCommand(ruleUnenforceCmd)
	ruleCmd.AddCommand(ruleListCmd)
	rootCmd.AddCommand(ruleCmd)
}

type ruleOp int

const (
	ruleOpDisable ruleOp = iota
	ruleOpAllow
	// ruleOpEnforce and ruleOpUnenforce edit enforce_rules (#5302).
	ruleOpEnforce
	ruleOpUnenforce
)

// removeID returns ids without id, and whether it was there.
func removeID(ids []string, id string) ([]string, bool) {
	next := make([]string, 0, len(ids))
	removed := false
	for _, x := range ids {
		if x == id {
			removed = true
			continue
		}
		next = append(next, x)
	}
	return next, removed
}

func ruleMutate(stdout, stderr io.Writer, ruleID string, op ruleOp) error {
	if ruleID == "" {
		return fmt.Errorf("rule ID is required")
	}

	configDir, err := resolveConfigDir()
	if err != nil {
		return err
	}

	if locked, why := managedLockReason(configDir); locked {
		if op == ruleOpEnforce || op == ruleOpUnenforce {
			// The synced policy file's enforce_rules is the admin's list, and
			// it is honoured on this host (#5302); the local CLI does not edit
			// it, as it does not edit disable_rules.
			return fmt.Errorf("refusing to modify policy in managed mode (%s): only the admin's policy applies; enforce_rules comes from the admin's policy", why)
		}
		return fmt.Errorf("refusing to modify policy in managed mode (%s): only the admin's policy applies; local disables are ignored", why)
	}

	policyFile := filepath.Join(configDir, "policy.yaml")
	pol, hadComments, err := loadPolicyForEdit(policyFile)
	if err != nil {
		return err
	}

	switch op {
	case ruleOpDisable:
		if pol.IsRuleDisabled(ruleID) {
			_, _ = fmt.Fprintf(stdout, "rule %q is already disabled\n", ruleID)
			return nil
		}
		pol.DisableRules = append(pol.DisableRules, ruleID)
	case ruleOpAllow:
		next := pol.DisableRules[:0]
		removed := false
		for _, id := range pol.DisableRules {
			if id == ruleID {
				removed = true
				continue
			}
			next = append(next, id)
		}
		pol.DisableRules = next
		if !removed {
			_, _ = fmt.Fprintf(stdout, "rule %q was not disabled\n", ruleID)
			return nil
		}
	case ruleOpEnforce:
		if slices.Contains(pol.EnforceRules, ruleID) {
			_, _ = fmt.Fprintf(stdout, "rule %q is already enforced\n", ruleID)
			return nil
		}
		pol.EnforceRules = append(pol.EnforceRules, ruleID)
	case ruleOpUnenforce:
		var removed bool
		pol.EnforceRules, removed = removeID(pol.EnforceRules, ruleID)
		if !removed {
			_, _ = fmt.Fprintf(stdout, "rule %q was not enforced\n", ruleID)
			return nil
		}
	}

	if hadComments {
		_, _ = fmt.Fprintln(stderr, "note: comments in policy.yaml will be lost on rewrite. Edit by hand to preserve them.")
	}

	if err := savePolicyAtomically(policyFile, pol); err != nil {
		return err
	}

	switch op {
	case ruleOpDisable:
		_, _ = fmt.Fprintf(stdout, "disabled rule %q\n", ruleID)
	case ruleOpAllow:
		_, _ = fmt.Fprintf(stdout, "re-enabled rule %q\n", ruleID)
	case ruleOpEnforce:
		_, _ = fmt.Fprintf(stdout, "enforced rule %q: in audit-only mode its BLOCK still blocks\n", ruleID)
		if pol.IsRuleDisabled(ruleID) {
			_, _ = fmt.Fprintf(stderr, "note: %q is also in disable_rules, so it never fires; run `agentshield rule allow %s` to switch it back on\n", ruleID, ruleID)
		} else {
			noteUselessEnforce(stderr, ruleID)
		}
	case ruleOpUnenforce:
		_, _ = fmt.Fprintf(stdout, "unenforced rule %q: in audit-only mode its BLOCK is recorded as AUDIT\n", ruleID)
	}
	return nil
}

// noteUselessEnforce prints the config warning the policy gives for ruleID on
// the enforce list, if any: an id no loaded rule has, or a rule that never
// blocks. Every live surface prints it too, but on the hook's stderr, which
// most agents hide on an allowed call; the person typing `rule enforce` is the
// one who can act on it. A policy that does not load is the hook's to report.
func noteUselessEnforce(stderr io.Writer, ruleID string) {
	pol, _, err := loadCheckPolicy("")
	if err != nil {
		return
	}
	for _, w := range pol.ConfigWarnings() {
		if strings.HasPrefix(w, fmt.Sprintf("enforce_rules lists %q,", ruleID)) {
			_, _ = fmt.Fprintf(stderr, "note: %s\n", w)
		}
	}
}

func ruleList(stdout io.Writer) error {
	configDir, err := resolveConfigDir()
	if err != nil {
		return err
	}
	policyFile := filepath.Join(configDir, "policy.yaml")
	pol, _, err := loadPolicyForEdit(policyFile)
	if err != nil {
		return err
	}

	if len(pol.DisableRules) == 0 {
		_, _ = fmt.Fprintln(stdout, "no rules disabled")
	}
	for _, id := range pol.DisableRules {
		_, _ = fmt.Fprintln(stdout, id)
	}
	// enforce_rules (#5302), only when set, so the output above is
	// unchanged for a policy without the list.
	if len(pol.EnforceRules) > 0 {
		_, _ = fmt.Fprintln(stdout, "enforced in audit-only mode (enforce_rules):")
		for _, id := range pol.EnforceRules {
			_, _ = fmt.Fprintln(stdout, "  "+id)
		}
	}
	return nil
}

// resolveConfigDir returns ~/.agentshield (or the path config.Load reports).
func resolveConfigDir() (string, error) {
	if cfg, _ := config.Load(policyPath, logPath, mode); cfg != nil && cfg.ConfigDir != "" {
		return cfg.ConfigDir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, config.DefaultConfigDir), nil
}

// managedLockReason reports whether the local config has managed mode set.
// Returns (true, reason) when locked.
func managedLockReason(configDir string) (bool, string) {
	mc := config.LoadManaged(configDir)
	if mc != nil && mc.Managed {
		return true, "managed.json marks this install as managed"
	}
	return false, ""
}

// loadPolicyForEdit reads the user's policy.yaml. Missing file is fine — we
// return a fresh struct. Returns hadComments=true if the file contained any
// `# ...` lines, so the caller can warn the user before a write would lose
// them.
func loadPolicyForEdit(path string) (*policy.Policy, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &policy.Policy{Version: "0.1"}, false, nil
		}
		return nil, false, fmt.Errorf("read %s: %w", path, err)
	}

	var pol policy.Policy
	if err := yaml.Unmarshal(data, &pol); err != nil {
		return nil, false, fmt.Errorf("parse %s: %w", path, err)
	}
	if pol.Version == "" {
		pol.Version = "0.1"
	}

	return &pol, hasYAMLComments(data), nil
}

// policyFileHeader is the comment savePolicyAtomically puts at the top of the
// policy file, so a curious user opening it sees what generated it.
const policyFileHeader = "# AgentShield local policy\n" +
	"# Edit by hand to add custom rules; `agentshield rule disable/allow` updates `disable_rules:`,\n" +
	"# `agentshield rule enforce/unenforce` updates `enforce_rules:`.\n"

// oldPolicyFileHeader is the header written before enforce_rules existed
// (#5302). Files that carry it are still on disk.
const oldPolicyFileHeader = "# AgentShield local policy\n" +
	"# Edit by hand to add custom rules; `agentshield rule disable/allow` updates `disable_rules:`.\n"

// hasYAMLComments — naive but cheap: a line that, after leading whitespace,
// starts with `#`. Misses inline comments (`key: val # foo`) but those are
// preserved differently anyway and the warning is purely informational.
// The CLI's own header does not count: a rewrite puts it back, so nothing the
// user wrote is lost (#5348).
func hasYAMLComments(data []byte) bool {
	ours := strings.Split(policyFileHeader+oldPolicyFileHeader, "\n")
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") && !slices.Contains(ours, line) {
			return true
		}
	}
	return false
}

// savePolicyAtomically writes a Policy to path via tmp + rename so a crash
// mid-write doesn't leave a half-written file.
func savePolicyAtomically(path string, pol *policy.Policy) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}

	out, err := yaml.Marshal(pol)
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".policy-*.yaml")
	if err != nil {
		return fmt.Errorf("create tmp: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath) // no-op if Rename succeeded
	}()

	if _, err := tmp.WriteString(policyFileHeader + "\n"); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write tmp: %w", err)
	}
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close tmp: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}

// Block self-help text moved to internal/policy/remediation in PR #1640
// so both internal/cli/hook.go (Claude Code) and internal/mcp/handler.go
// (Cursor/Windsurf MCP proxy) can render the same disable hint.
