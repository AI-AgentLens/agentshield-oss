// Package assembly is the composition root for Shield's decision engines.
// Every surface that decides live agent actions builds its engine here: the
// shell hook, the hook's tool path, both MCP proxies and shield-server. That
// gives a cross-cutting feature (an org overlay, data labels; #4315) one place
// to be installed, so it cannot silently skip a surface. Data labels skipping
// the hook's tool path (#4318) is what that costs today.
//
// The package sits above the core. internal/archtest keeps the core from
// importing it, and checks that enforcing surfaces construct engines only
// through here.
package assembly

import (
	"fmt"
	"io"
	"os"

	"github.com/AI-AgentLens/agentshield/internal/execenv"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// ShellEngine builds the shell decision engine for a merged policy.
//
// mode is the enforcement mode. "audit-only" downgrades BLOCK and
// REQUIRE_APPROVAL to AUDIT inside the engine, so every caller gets the same
// behaviour without repeating the downgrade (#1952), except a self-protection
// BLOCK, which blocks in either mode (#4337 review B1, mcp.ShellSelfProtectionKeep),
// and a BLOCK a rule in the policy's enforce_rules decided (#5302), which the
// engine reads from pol.
//
// The execution context is detected from this process's environment (#3291),
// so context-scoped rules (match.context.ci) tighten posture when the
// evaluating process runs inside a CI/CD runner.
//
// The dry-run reading layer (#3798, policy.Engine.EvaluateDryRun) is on
// unless a caller passes DryRun(false): every surface with a config passes
// its analyzer.dry_run, the kill switch.
func ShellEngine(pol *policy.Policy, maxParseDepth int, mode string, opts ...ShellOption) (*policy.Engine, error) {
	engine, err := policy.NewEngineWithAnalyzers(pol, maxParseDepth)
	if err != nil {
		return nil, err
	}
	for _, opt := range opts {
		opt(engine)
	}
	// Settings that load leniently instead of failing (an invalid
	// network.enforce_allowlist value, #4437) are reported here, the one place
	// every live surface builds its engine, so none can stay silent about it.
	for _, w := range pol.ConfigWarnings() {
		_, _ = fmt.Fprintf(configWarnings, "[AgentShield] warning: %s\n", w)
	}
	engine.SetMode(mode)
	// Audit-only keeps a self-protection BLOCK, by the rule the tool-call
	// surfaces apply (#4337 review B1, #4395): a self-protection rule decided
	// it, or the command changes AgentShield's state or an agent's hook or MCP
	// configuration file.
	engine.SetSelfProtectionKeep(mcp.ShellSelfProtectionKeep(pol))
	engine.SetExecContext(execenv.Detect(os.Getenv))
	return engine, nil
}

// ShellOption adjusts an engine ShellEngine builds.
type ShellOption func(*policy.Engine)

// DryRun turns the dry-run reading layer on or off (config.AnalyzerConfig.DryRun).
func DryRun(on bool) ShellOption {
	return func(e *policy.Engine) { e.SetDryRun(on) }
}

// FailClosed tells the engine that this host refuses a call it could not
// evaluate (managed fail_closed): one crashed analyzer is then a failed
// evaluation, whatever the others found (#4334).
func FailClosed(on bool) ShellOption {
	return func(e *policy.Engine) { e.SetCrashDecides(on) }
}

// configWarnings is where ShellEngine reports Policy.ConfigWarnings. A
// variable so tests can capture it.
var configWarnings io.Writer = os.Stderr

// MCPEvaluator builds the MCP tool-call evaluator for a merged MCP policy.
// mode is as for ShellEngine; "" means enforce.
//
// shell is what the shell policy the same surface enforces says about tool
// calls (policy.LoadDeclaredToolCallInputs, or a loaded shell policy's
// ForToolCalls), in one value so a surface cannot pass one half and not the
// other. It is a parameter rather than an option so that no surface can build
// an evaluator without deciding what to pass; the zero value means the
// surface has no shell policy to take it from.
//
//   - shell.ProtectedPaths: the customer's patterns among them
//     (policy.CustomerProtectedPaths) apply to the file-path arguments of tool
//     calls, so a path a pack protects from `cat` is protected from the
//     agent's Read, Write and Edit too (#4645).
//   - shell.DisableRules: a tool-call rule it lists no longer matches, as the
//     shell engine skips a shell rule it lists (#5001). This is the one place
//     the list reaches the tool-call surfaces. It decides only which rules
//     can match: the evaluator's receipt indexes (sentinels, rule taxonomy,
//     self-protection) keep the policy as loaded (PolicyEvaluator.
//     DisableRules). The caller passes the list its shell side applies:
//     where that side ignores a managed host's local list, so does the caller.
//   - shell.EnforceRules: in audit-only mode a tool-call BLOCK a rule it lists
//     decided is kept, as a shell BLOCK is (#5302). The evaluator applies it
//     wherever the mode is applied to its verdicts
//     (ApplyModeKeepingSelfProtection, the proxies' applyToolCallMode). No
//     surface drops it on a managed host: it only keeps a BLOCK enforce mode
//     makes.
func MCPEvaluator(pol *mcp.MCPPolicy, shell policy.ToolCallInputs, mode string) *mcp.PolicyEvaluator {
	evaluator := mcp.NewPolicyEvaluator(pol)
	evaluator.DisableRules(shell.DisableRules)
	evaluator.EnforceRules(shell.EnforceRules)
	evaluator.SetMode(mode)
	evaluator.SetProtectedPaths(policy.CustomerProtectedPaths(shell.ProtectedPaths))
	return evaluator
}
