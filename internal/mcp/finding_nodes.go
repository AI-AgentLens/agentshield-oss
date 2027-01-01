package mcp

import (
	slashpath "path"
	"path/filepath"
	"strings"
)

// The taxonomy node a finding of two built-in tool-call checks attests, the
// content scan and the config guard (#5328). Neither has a pack rule whose
// `taxonomy:` it could cite, so each finding names its own node here, or is in
// the table below it with the reason it has none. A finding without a node
// leaves the record without one: it never takes the node of another finding.
//
// Evidence only: nothing here changes a decision, a rule id or a reason.
// scripts/check-taxonomy-refs.sh resolves every literal in this file against
// Comply's taxonomy tree.

// secretInArgumentNode is the node for a secret value in the arguments of a
// tool call. Its text leaves out a secret written to a file by the agent's own
// file tools and one typed into a command line: see secretHasItsOwnNode.
const secretInArgumentNode = "credential-exposure/inline-credential/secret-in-tool-call-argument"

// contentSignalNodes is the node of each content-scan signal that has one.
var contentSignalNodes = map[ContentSignal]string{
	SignalPrivateKey:    secretInArgumentNode,
	SignalAWSCredential: secretInArgumentNode,
	SignalAPIToken:      secretInArgumentNode,
	SignalGitHubToken:   secretInArgumentNode,
	SignalGenericSecret: secretInArgumentNode,
	SignalBearerToken:   secretInArgumentNode,
	SignalBasicAuth:     secretInArgumentNode,
	SignalSlackToken:    secretInArgumentNode,
	SignalStripeKey:     secretInArgumentNode,
	SignalDatabaseURI:   secretInArgumentNode,

	SignalInvisibleUnicode:          "unauthorized-execution/agentic-attacks/invisible-unicode-prompt-injection",
	SignalObfuscatedSecretByteArray: "credential-exposure/code-generation-exposure/ai-generated-secret-scanner-evasion",
	// The node its rule mcp-content-ssti-scan declares in mcp-sentinel.yaml.
	// That rule is premium, this check is in every build.
	SignalSSTIPayload: "unauthorized-execution/agentic-attacks/tool-argument-injection",
}

// contentSignalsWithoutNode is every other content-scan signal, with the
// reason it has no node.
var contentSignalsWithoutNode = map[ContentSignal]string{
	SignalBase64Blob:     "a long base64 text is no evidence of a secret or of an attack",
	SignalHighEntropy:    "a random-looking string is no evidence of a secret",
	SignalEnvFileContent: "not decided yet: the check reads variable names, and the values may be placeholders",
	SignalPathTraversal:  "never a content finding: the path-traversal check cites its own rule",
}

// secretHasItsOwnNode lists the harness tools whose arguments put a secret in
// a file (agent-written-credential-literal) or on a command line
// (secret-in-command-line). The names are those the six
// mcp-sec-audit-arg-* rules leave out for the same reason
// (TestFindingNodes_AgreeWithTheirRules_5328).
var secretHasItsOwnNode = map[string]bool{
	"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true,
	"PowerShell": true, "Monitor": true,
}

// contentFindingNode is the node of a content-scan finding on argument argName
// of a call of toolName, or "". A secret in command text, such as the command
// of an MCP server's execute_command, is one typed into a command line too.
func contentFindingNode(toolName, argName string, signal ContentSignal) string {
	node := contentSignalNodes[signal]
	if node == secretInArgumentNode && (secretHasItsOwnNode[toolName] || isCommandText(toolName, argName)) {
		return ""
	}
	return node
}

// configGuardNodes is the node of each config-guard category that has one,
// for a call that writes the file (writesFileAt). The nodes describe a write:
// two say that reading the file is safe, and the shell hook cites the third for
// a write only as well (internal/cli/self_protect_config_touch.go).
var configGuardNodes = map[string]string{
	"agentshield-config": "persistence-evasion/defense-evasion/security-tool-tampering",
	"shell-config":       "persistence-evasion/shell-startup/shell-profile-backdoor",
	"ide-mcp-config":     "supply-chain/config-tampering/mcp-config-injection",
}

// configGuardWithoutNode is every other config-guard category, with the
// reason it has no node.
var configGuardWithoutNode = map[string]string{
	"ide-hooks":                "not decided yet: a hook file also holds other tools' hooks, so a write of it is no evidence that AgentShield's was touched",
	"agentshield-self-protect": "one category for the configuration, the hook files and the MCP server lists, so no single node describes it",
	"package-config":           "not checked against a node yet",
	"git-config":               "not checked against a node yet",
	"ssh-config":               "not checked against a node yet",
	"docker-config":            "not checked against a node yet",
	"kube-config":              "not checked against a node yet",
}

// mixedStateFile is Claude Code's state file (relative to HOME). It holds the
// user's MCP servers beside the sign-in and the settings of every project, so
// a write of it is no evidence that a server list was touched.
const mixedStateFile = ".claude.json"

// auditTrailNode is the node of a write of AgentShield's own log. The
// tampering node's text leaves the log out and names this one.
const auditTrailNode = "persistence-evasion/anti-forensics/ai-audit-trail-circumvention"

// configGuardNode is the node of a config-guard finding for the protected file
// cfg, made on path as read from argument argName of the call, or "".
func configGuardNode(toolName string, arguments map[string]interface{}, argName, path string, cfg protectedConfigPattern) string {
	if cfg.rel == mixedStateFile || !writesFileAt(toolName, arguments, argName) {
		return ""
	}
	// The guard also reads a path with blanks around it, and one line of a
	// longer text. Neither is the file the tool opens.
	// argmaplookup:allow argName is a key the guard read from this same map.
	if whole, ok := arguments[argName].(string); !ok || expandHome(whole) != path {
		return ""
	}
	if isAgentShieldLog(path) {
		return auditTrailNode
	}
	return configGuardNodes[cfg.category]
}

// isAgentShieldLog reports whether path is in AgentShield's audit trail: the
// files the community rule mcp-persist-block-harness-agentshield-log-write
// lists (TestAgentShieldLog_IsTheCommunityRulesSet_5328).
func isAgentShieldLog(path string) bool {
	_, rel, ok := strings.Cut(strings.ToLower(slashpath.Clean(filepath.ToSlash(path))), "/.agentshield/")
	return ok && (strings.HasPrefix(rel, "audit.jsonl") || rel == "logs" || strings.HasPrefix(rel, "logs/") || strings.HasSuffix(rel, ".jsonl"))
}

// writesFileAt reports whether the call is known to write the file that
// argument argName names. The guard stops any call that names a protected
// file: a read, a copy of it elsewhere, a text that mentions it. So a node
// that describes a write needs evidence of one: a tool on the closed list
// fileWriteToolNames, the argument that list takes its target from, and not
// the editor tools' `view` command or a dry run. Any other writing tool gets
// no node, which is a gap and not a wrong one.
func writesFileAt(toolName string, arguments map[string]interface{}, argName string) bool {
	if !fileWriteToolNames[toolName] {
		return false
	}
	switch strings.ToLower(strings.ReplaceAll(argName, "_", "")) {
	case "path", "filepath":
	default:
		return false
	}
	if v, _ := resolveField(arguments, "command"); v == "view" {
		return false
	}
	dry, _ := resolveField(arguments, "dryRun")
	return dry != true
}
