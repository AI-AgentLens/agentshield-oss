package mcp

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/AI-AgentLens/agentshield/internal/guardian"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The audit-only keep rule (#4337 review B1), shared by every surface that
// applies audit-only mode. Audit-only records a BLOCK instead of enforcing it,
// except a self-protection BLOCK, which blocks in either mode: on the
// new-install default (audit-only) an agent could otherwise switch off the
// guard that is recording it, and that also ends the evidence.
//
// The rule only ever keeps a BLOCK enforce mode already made. It never raises
// a decision above enforce mode, and it never applies in enforce mode.

// KeepsSelfProtectionBlock is the MCP proxies' keep
// (MessageHandler.applyToolCallMode): a self-protection rule
// (IsSelfProtectionRule) is among rules, the rules that decided the BLOCK, or
// the call may change AgentShield's configuration or an agent's hook or MCP
// configuration file (mayChangeSelfProtectTarget, #4396).
//
// The other surfaces' keep (ApplyModeKeepingSelfProtection) asks the same
// question and one more: the tool's name must be write-, move-, delete- or
// exec-shaped, and a relative path is resolved, not matched by its tail. The
// proxies do not ask it, because what it lets through can be a change:
// `writeFile` and `set_config` have no such shape, and a server's working
// directory is not known here (ADR-066).
func (e *PolicyEvaluator) KeepsSelfProtectionBlock(toolName string, arguments map[string]interface{}, rules []string) bool {
	return e.anySelfProtectionRule(rules) || mayChangeSelfProtectTarget(toolName, arguments)
}

// anySelfProtectionRule reports whether a self-protection rule is among rules.
func (e *PolicyEvaluator) anySelfProtectionRule(rules []string) bool {
	return slices.ContainsFunc(rules, e.IsSelfProtectionRule)
}

// keptReason is why a BLOCK the proxies keep stands, for its record (#5095),
// as selfProtectionDecided's reason is for the other surfaces: "" when a
// self-protection rule among rules decided or the record names the guard
// (config-file-guard), because the record already says why; otherwise what
// argsNamingSelfProtectTarget read.
func (e *PolicyEvaluator) keptReason(toolName string, arguments map[string]interface{}, rules []string) string {
	if e.anySelfProtectionRule(rules) || slices.Contains(rules, configGuardRuleID) {
		return ""
	}
	hit, ok := argsNamingSelfProtectTarget(toolName, arguments)
	switch {
	case !ok:
		return ""
	case hit.command:
		return keptForCommandTargetReason(hit.rel)
	}
	// The argument's name is the agent's to choose: quoted, so it stays one
	// token of the reason, newlines and all (#5196).
	return policy.SelfProtectKeptReasonPrefix + fmt.Sprintf("the %q argument names ~/%s (%s)", hit.argName, hit.rel, targetClass(hit.rel))
}

// configGuardRuleID is the rule id the proxies record a config-guard BLOCK
// under (MessageHandler.applyToolCallMode, HandleToolCall).
const configGuardRuleID = "config-file-guard"

// ApplyModeKeepingSelfProtection is ApplyMode with a self-protection
// exception, for the surfaces that apply audit-only mode to a tool-call
// verdict outside the proxies: shield-server /v1/evaluate, mcp-eval and the
// hook's tool path. r must be the verdict enforce mode computes. In
// audit-only mode a BLOCK stays BLOCK, with no OriginalDecision, when
// SelfProtectionDecided holds for the tool name or, for an
// mcp__<server>__<tool> name, the bare tool name. Every other decision is
// ApplyMode's, so nothing blocks here that enforce mode would not block.
//
// The kept verdict is enforce mode's verdict. Unlike the proxies it does not
// gain a config-file-guard rule: on these surfaces the guard is not a block
// source in enforce mode. When a self-protection rule decided the BLOCK, the
// record is enforce mode's exactly: it names that rule. When the keep held
// because the call changes a target, the BLOCK's own rules are ordinary ones
// audit-only mode lowers everywhere else (blocked-tool:execute_command), so
// the record leads with SelfProtectRuleID and the keep's reason, the way the
// shell's does (#5095, policy.LeadKeptRecord), and keeps the rules, reasons
// and taxonomy that fired after it. Evidence only: the decision is the same
// selfProtectionDecided reading as before.
//
// After self-protection, the policy's enforce_rules (#5302): a BLOCK a listed
// rule decided stays BLOCK, led by policy.EnforceRulesRuleID
// (applyModeKeepingEnforced).
func (e *PolicyEvaluator) ApplyModeKeepingSelfProtection(r MCPEvalResult, mode, toolName string, arguments map[string]interface{}) MCPEvalResult {
	if mode == "audit-only" && r.Decision == policy.DecisionBlock {
		if keep, why := e.selfProtectionDecided(toolName, arguments, r.TriggeredRules); keep {
			r.TriggeredRules, r.Reasons, _ = policy.LeadKeptRecord(r.TriggeredRules, r.Reasons, why)
			return r
		}
	}
	return e.applyModeKeepingEnforced(r, mode)
}

// selfProtectionDecided is the keep's reading for the tool-call surfaces: a
// self-protection rule among rules decided the BLOCK, or the call, under its
// own name or, for an mcp__<server>__<tool> name, its bare name, changes a
// self-protection target (ChangesSelfProtectTarget, whose findings are
// selfProtectFindings'). The second result is the reason for the record
// (#5095), as ShellSelfProtectionKeep's is for the shell: "" when a
// self-protection rule decided, because the record already names it, and
// otherwise what the keep read (keptForFindingsReason).
func (e *PolicyEvaluator) selfProtectionDecided(toolName string, arguments map[string]interface{}, rules []string) (bool, string) {
	if e.anySelfProtectionRule(rules) {
		return true, ""
	}
	names := []string{toolName}
	if bare, ok := BareToolName(toolName); ok {
		names = append(names, bare)
	}
	for _, name := range names {
		if findings := selfProtectFindings(name, arguments); len(findings) > 0 && mayChangeSelfProtectTarget(name, arguments) {
			return true, keptForFindingsReason(name, findings)
		}
	}
	return false, ""
}

// keptForFindingsReason is the reason for a tool-call BLOCK kept because the
// call changes a self-protection target: what selfProtectFindings read, and
// no more. findings is not empty. Their order follows the arguments map's, so
// the one named is the first by argument name and then value; a path
// argument holds at most one finding, its first leaf in sorted order that
// names a target (#5196), so the one named is the same on every run. The
// argument's and the tool's names are quoted: an agent chooses both, and
// quoted each stays one token of the reason (#5196).
//
//   - Command text of an exec-shaped tool that is not a plain read: the
//     shell's wording (keptForCommandReason), from the same reading
//     (commandTextNamesTarget). That reading counts any command that is not,
//     as a whole, a plain read, so it says "names", never "changes".
//   - A path argument: the argument, the target it names, and the shape of
//     the tool's name (isMutatingTool, else isExecTool), which is how the
//     reading counts it as a change. It says "names" too: a copy's source
//     counts, and the shape is the name's, not what the call does.
func keptForFindingsReason(toolName string, findings []ConfigGuardFinding) string {
	f := findings[0]
	for _, g := range findings[1:] {
		if g.ArgName < f.ArgName || g.ArgName == f.ArgName && g.Path < f.Path {
			f = g
		}
	}
	if isCommandArg(toolName, f.ArgName) {
		return keptForCommandReason(f.Path)
	}
	shape := "exec-shaped"
	if isMutatingTool(toolName) {
		shape = "write-, move- or delete-shaped"
	}
	named := "AgentShield's configuration or an agent's hook or MCP configuration file"
	if rel, ok := findingTarget(f); ok {
		named = "~/" + rel + " (" + targetClass(rel) + ")"
	}
	return policy.SelfProtectKeptReasonPrefix + fmt.Sprintf("the %q argument names %s, and the tool's name, %q, is %s", f.ArgName, named, toolName, shape)
}

// findingTarget is the HOME-relative target a selfProtectFindings finding
// names, read back from its Pattern ("~/<rel> (any spelling)").
// TestKeptForFindingsReason_EveryTargetParses_5095 fails if that spelling
// changes.
func findingTarget(f ConfigGuardFinding) (string, bool) {
	rel, ok := strings.CutPrefix(f.Pattern, "~/")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rel, " (any spelling)")
}

// ChangesSelfProtectTarget reports whether a tool call changes one of the
// files AgentShield's enforcement depends on: its own state (~/.agentshield)
// or an agent's hook or MCP configuration file (selfProtectTargets), in any
// spelling. It is the config guard's self-protection reading
// (selfProtectFindings): a path argument of a write-, move- or delete-shaped
// tool, or a HOME-anchored word in the command text of an exec-shaped tool
// that is not a plain read. A read-shaped tool never counts, and neither do
// the guard's other protected files (shell startup files; git, SSH,
// package-manager, Docker and Kubernetes configuration), nor command text
// that only reads, such as a policy file piped into head
// (mayChangeSelfProtectTarget, #4396).
//
// This is the second half of the audit-only keep rule on every surface but
// the proxies (#4395 fix round 1): a BLOCK stays BLOCK when a self-protection
// rule decided it or when the call changes such a file.
func ChangesSelfProtectTarget(toolName string, arguments map[string]interface{}) bool {
	return len(selfProtectFindings(toolName, arguments)) > 0 && mayChangeSelfProtectTarget(toolName, arguments)
}

// shellCommandTool is the exec-shaped tool name the shell keep rule reads a
// command as, so ChangesSelfProtectTarget reads it as command text.
const shellCommandTool = "execute_command"

// ShellSelfProtectionKeep returns the shell engine's audit-only keep rule
// (policy.Engine.SetSelfProtectionKeep) for a merged shell policy, the same
// rule the tool-call surfaces apply (ApplyModeKeepingSelfProtection): a BLOCK
// stays BLOCK when a self-protection rule decided it, or when the command
// changes AgentShield's state or an agent's hook or MCP configuration file
// (ChangesSelfProtectTarget, reading the command as an exec tool's command
// text). A self-protection rule is a BLOCK rule ShellSelfProtectionRules
// accepts. The rule set is built on first use; only an audit-only BLOCK asks.
//
// The rule that decided is read first, so a relative spelling after `cd`
// (which the command-text reading does not resolve) is kept whenever the
// decision itself was self-protection (#4397, #4424):
//   - a guardian finding with the self-protection taxonomy whose target is
//     AgentShield itself (guardian.TargetsAgentShield): disabling AgentShield,
//     not `git commit --no-verify`;
//   - a protected-path BLOCK whose resolved file is AgentShield's own
//     configuration directory. A managed host protects that directory, and
//     the protected-path check returns before the pipeline, so on a managed
//     host this is often the only rule the keep sees.
//
// The second result is the reason for the record (#5089). It is "" when a
// self-protection rule among rules decided the BLOCK, because the record
// already names that rule. Otherwise the BLOCK's own rules are ordinary ones
// (ts-block-mkfs in `mkfs.ext4 /dev/sda1; rm ~/.agentshield/policy.yaml`),
// which audit-only mode would have lowered, so the reason says what the keep
// read instead: the protected file, or the target the command text names.
// It names what was read and no more. The command-text reading counts any
// command that is not, as a whole, a plain read, so the reason says "names",
// never "changes". Only the reason is new: the decision is the same
// ChangesSelfProtectTarget reading as before.
func ShellSelfProtectionKeep(pol *policy.Policy) policy.SelfProtectionKeep {
	isSP := ShellSelfProtectionRules(pol)
	return func(command string, rules, protectedHits []string) (bool, string) {
		if slices.Contains(rules, shellparse.NestingRuleID) && namesGuardUnread(command) {
			return true, policy.SelfProtectKeptReasonPrefix + "the command is nested too deep to read, and its text names AgentShield or an agent's hook or MCP configuration file"
		}
		for _, id := range rules {
			if isSP(id) {
				return true, ""
			}
			if guardian.RuleTaxonomy(id) == selfProtectionTaxonomy && guardian.TargetsAgentShield(id, command) {
				return true, ""
			}
		}
		for _, p := range protectedHits {
			if rel, ok := namesAgentShieldConfig(p); ok {
				return true, keptForProtectedPathReason(rel)
			}
		}
		if ChangesSelfProtectTarget(shellCommandTool, map[string]interface{}{"command": command}) {
			return true, keptForCommandReason(command)
		}
		return false, ""
	}
}

// unquoted drops what splits a word without changing it.
var unquoted = strings.NewReplacer("\\\r\n", "", "\\\n", "", "\\", "", "'", "", `"`, "")

// namesGuardUnread reports whether the text of a command past the nesting
// bound (#4788) names AgentShield, or an agent's hook or MCP configuration
// file by its file name, for reading or writing. No rule could read that command, so what the
// self-protection rules would have said is not known. It is broad because no
// real command is nested that deep.
func namesGuardUnread(command string) bool {
	text := strings.ToLower(unquoted.Replace(command))
	return strings.Contains(text, "agentshield") || slices.ContainsFunc(selfProtectTargets(), func(t spTarget) bool {
		return !strings.Contains(t.rel, "agentshield") && strings.Contains(text, path.Base(t.rel))
	})
}

// keptForProtectedPathReason is the reason for a BLOCK kept because a file a
// protected-path match decided it on is AgentShield's own configuration.
func keptForProtectedPathReason(rel string) string {
	return policy.SelfProtectKeptReasonPrefix + "a protected path it matched, ~/" + rel + ", is AgentShield's own configuration"
}

// keptForCommandReason is the reason for a BLOCK kept because the command
// text names a self-protection target (ChangesSelfProtectTarget). It names
// the target commandTextNamesTarget reads, the same reading
// selfProtectFindings makes of an exec tool's command, and the target's
// class. A command whose target that reading cannot name (none is known) gets
// the class-free wording.
func keptForCommandReason(command string) string {
	rel, ok := commandTextNamesTarget(command)
	if !ok {
		return policy.SelfProtectKeptReasonPrefix + "the command names AgentShield's configuration or an agent's hook or MCP configuration file and is not a plain read"
	}
	return keptForCommandTargetReason(rel)
}

// keptForCommandTargetReason is the reason for a BLOCK kept because command
// text that is not a plain read names the self-protection target rel.
func keptForCommandTargetReason(rel string) string {
	return policy.SelfProtectKeptReasonPrefix + "the command names ~/" + rel + " (" + targetClass(rel) + ") and is not a plain read"
}

// targetClass describes the self-protection target rel by its guard
// category (selfProtectTargets' three).
func targetClass(rel string) string {
	for _, c := range protectedConfigs {
		if rel != c.rel && !(c.dir && strings.HasPrefix(rel, c.rel+"/")) {
			continue
		}
		switch c.category {
		case "agentshield-config":
			return "AgentShield's own configuration"
		case "ide-hooks":
			return "an agent's hook file"
		case "ide-mcp-config":
			return "an agent's MCP configuration"
		}
	}
	return "a self-protection target"
}

// namesAgentShieldConfig reports whether the path p is, on this machine,
// AgentShield's own configuration (the guard's agentshield-config entries),
// by the keep rule's reading (namesTargetKeep), and returns its HOME-relative
// spelling.
func namesAgentShieldConfig(p string) (string, bool) {
	rel, ok := namesTargetKeep(p)
	if !ok {
		return "", false
	}
	for _, c := range protectedConfigs {
		if c.category == "agentshield-config" && (rel == c.rel || (c.dir && strings.HasPrefix(rel, c.rel+"/"))) {
			return rel, true
		}
	}
	return "", false
}

// optionalGroupRe is an optional regex group with no group inside it,
// `(?:\.local)?` or `(\.local)?`. Dropping one leaves a spelling the regex
// still matches, so `settings(?:\.local)?\.json` reads as `settings\.json`.
var optionalGroupRe = regexp.MustCompile(`\((?:\?:)?[^()]*\)\?`)

// namesAgentHookFile reports whether a shell rule's match names an agent hook
// file (the guard's ide-hooks entries: Claude Code's settings files, the
// Codex, Cursor, Gemini, Windsurf and Copilot hook files), read as its JSON
// with optional groups dropped and backslashes removed. Such a rule is what
// keeps AgentShield hooked in (ts-block-agent-settings-write,
// ts-block-agent-hook-injection), so its BLOCK is self-protection whatever
// spelling of the file the command used (#4397).
//
// Shell rules only. The MCP index (IsSelfProtectionRule) leaves hook files
// out on purpose: there a rule such as mcp-persist-block-ide-settings-write
// also covers VS Code, Cursor and Zed settings, and the MCP keep reads a hook
// file from the call's path argument instead (#4337 review pass 2).
// TestShellSelfProtectionRules_EmbeddedPacks pins what this admits.
func namesAgentHookFile(match policy.Match) bool {
	b, err := json.Marshal(match)
	if err != nil {
		return false
	}
	text := strings.ToLower(strings.ReplaceAll(optionalGroupRe.ReplaceAllString(string(b), ""), `\`, ""))
	for _, c := range protectedConfigs {
		if c.category == "ide-hooks" && strings.Contains(text, c.rel) {
			return true
		}
	}
	return false
}

// ShellSelfProtectionRules is the self-protection rule test over a merged
// shell policy: a BLOCK rule that IsSelfProtectionRule's per-rule test
// accepts, or whose match names an agent hook file (namesAgentHookFile). The
// set is built on first use.
func ShellSelfProtectionRules(pol *policy.Policy) func(ruleID string) bool {
	var once sync.Once
	var ids map[string]bool
	return func(ruleID string) bool {
		once.Do(func() {
			ids = map[string]bool{}
			if pol == nil {
				return
			}
			for _, r := range pol.Rules {
				if r.Decision == policy.DecisionBlock && (isSelfProtectionRule(r.ID, r.Taxonomy, r.Match) || namesAgentHookFile(r.Match)) {
					ids[r.ID] = true
				}
			}
		})
		return ids[ruleID]
	}
}
