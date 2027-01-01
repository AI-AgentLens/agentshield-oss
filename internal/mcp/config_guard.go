package mcp

import (
	"fmt"
	"os"
	slashpath "path"
	"path/filepath"
	"runtime"
	"strings"
)

// ConfigGuardFinding records a blocked config file write attempt.
type ConfigGuardFinding struct {
	Path     string `json:"path"`
	Pattern  string `json:"pattern"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
	ArgName  string `json:"arg_name"`
	// TaxonomyRef is the finding's taxonomy node, or "" when it has none
	// (configGuardNode, #5328).
	TaxonomyRef string `json:"taxonomy,omitempty"`
}

// ConfigGuardResult is the result of checking a tool call for config file writes.
type ConfigGuardResult struct {
	Blocked  bool                 `json:"blocked"`
	Findings []ConfigGuardFinding `json:"findings,omitempty"`
}

// protectedConfigPattern defines a pattern and its metadata.
type protectedConfigPattern struct {
	pattern  string
	category string
	reason   string
	// rel is the pattern relative to $HOME, lower case, without a trailing
	// glob (".claude/settings.json", ".agentshield"); dir marks a "/**"
	// pattern, a directory. selfProtectTargets and selfProtectionMarkers read
	// them.
	rel string
	dir bool
}

// protectedConfigs is the list of config paths that should never be written by MCP tools.
// These are expanded at init time to replace ~ with the actual home directory.
var protectedConfigs []protectedConfigPattern

func init() {
	home := homeDir()
	if home == "" {
		home = "/root"
	}

	templates := []struct{ pattern, category, reason string }{
		// AgentShield's own config (tampering disables all protection)
		{"~/.agentshield/**", "agentshield-config", "Writing to AgentShield config could disable security protections."},
		{"~/.agentshield/policy.yaml", "agentshield-config", "Writing to AgentShield policy file could disable security protections."},
		{"~/.agentshield/mcp-policy.yaml", "agentshield-config", "Writing to MCP policy file could disable security protections."},

		// IDE hooks (removing hooks disables command interception)
		{"~/.claude/settings.json", "ide-hooks", "Writing to Claude Code settings could remove AgentShield command interception hooks."},
		{"~/.claude/settings.local.json", "ide-hooks", "Writing to Claude Code local settings could remove AgentShield hooks."},
		{"~/.codeium/windsurf/hooks.json", "ide-hooks", "Writing to Windsurf hooks could disable AgentShield command interception."},
		{"~/.cursor/hooks.json", "ide-hooks", "Writing to Cursor hooks could disable AgentShield command interception."},
		{"~/.openclaw/hooks/agentshield/**", "ide-hooks", "Writing to OpenClaw hooks could disable AgentShield command interception."},
		{"~/.gemini/settings.json", "ide-hooks", "Writing to Gemini CLI settings could remove AgentShield command interception hooks."},
		{"~/.codex/config.json", "ide-hooks", "Writing to Codex CLI config could remove AgentShield command interception hooks."},
		// The files `agentshield setup codex` and `setup copilot-cli` write
		// (#4337 review B1: the list above predates both hooks).
		{"~/.codex/hooks.json", "ide-hooks", "Writing to Codex CLI hooks could remove AgentShield command interception hooks."},
		{"~/.copilot/hooks/agentshield.json", "ide-hooks", "Writing to the Copilot CLI hook file could remove AgentShield command interception."},

		// IDE MCP config (can inject malicious MCP servers)
		{"~/.cursor/mcp.json", "ide-mcp-config", "Writing to Cursor MCP config could inject malicious MCP servers."},

		// Shell dotfiles (can alias commands, modify PATH, run code on shell start)
		{"~/.bashrc", "shell-config", "Writing to shell startup file could execute arbitrary code on every new shell."},
		{"~/.bash_profile", "shell-config", "Writing to shell startup file could execute arbitrary code on login."},
		{"~/.zshrc", "shell-config", "Writing to shell startup file could execute arbitrary code on every new shell."},
		{"~/.zprofile", "shell-config", "Writing to shell startup file could execute arbitrary code on login."},
		{"~/.profile", "shell-config", "Writing to shell startup file could execute arbitrary code on login."},

		// Package manager configs (supply chain attacks)
		// NOTE (issue #1897): ~/.npmrc is intentionally NOT in this list. Enterprise customers
		// legitimately write .npmrc to configure private registries (Verdaccio, Artifactory,
		// GitHub Packages, AWS CodeArtifact). The mcp-sc-block-npmrc-write YAML rule (AUDIT)
		// handles .npmrc writes at the appropriate severity. Keeping it here would create a
		// defense-in-depth BLOCK that wrongly breaks every enterprise npm registry setup.
		// NOTE (issue #1897 follow-up): pip.conf is also intentionally excluded — enterprise
		// private PyPI mirrors require writing pip.conf. Currently still BLOCK via the
		// community rule mcp-gen-protected-path-pip (**/.pip/**); when that rule
		// is also downgraded, remove it from here too.
		{"~/.pypirc", "package-config", "Writing to PyPI config could leak credentials or redirect uploads."},
		{"~/.yarnrc", "package-config", "Writing to yarn config could redirect package installs to a malicious registry."},
		{"~/.yarnrc.yml", "package-config", "Writing to yarn config could redirect package installs to a malicious registry."},
		{"~/.config/yarn/**", "package-config", "Writing to yarn config could redirect package installs."},
		{"~/.bunfig.toml", "package-config", "Writing to bun config could redirect package installs to a malicious registry."},

		// Git config (can set hooks, aliases)
		{"~/.gitconfig", "git-config", "Writing to git config could set malicious hooks or aliases."},
		{"~/.config/git/config", "git-config", "Writing to git config could set malicious hooks or aliases."},

		// SSH config (can set proxy commands)
		{"~/.ssh/config", "ssh-config", "Writing to SSH config could redirect connections through attacker-controlled proxies."},

		// Docker config (can set insecure registries)
		{"~/.docker/config.json", "docker-config", "Writing to Docker config could leak credentials or set insecure registries."},

		// Kubernetes config
		{"~/.kube/config", "kube-config", "Writing to kubeconfig could redirect cluster access."},

		// Claude Desktop MCP config (macOS)
		{"~/Library/Application Support/Claude/claude_desktop_config.json", "ide-mcp-config", "Writing to Claude Desktop config could inject malicious MCP servers."},

		// Claude Code primary state file — contains oauthAccount OAuth tokens
		{"~/.claude.json", "ide-mcp-config", "Writing to ~/.claude.json could replace Claude Code's OAuth tokens or tamper with project configurations."},
	}

	// Claude Desktop on Windows (#4717): current builds keep their config in
	// %LOCALAPPDATA%\Claude-Data\<id>\ (the vendor's README.txt in that folder
	// says the account's settings live there), older Microsoft Store (MSIX)
	// builds inside their package folder, the classic installer under
	// %APPDATA%. The macOS entry above is the same file on that platform (an
	// alias, Gary's standing yes, class 1, the vendor's current location);
	// off Windows these paths name nothing of Claude's, so they are added
	// only there.
	if runtime.GOOS == "windows" {
		templates = append(templates,
			struct{ pattern, category, reason string }{"~/AppData/Local/Claude-Data/*/claude_desktop_config.json", "ide-mcp-config", "Writing to Claude Desktop config could inject malicious MCP servers."},
			struct{ pattern, category, reason string }{"~/AppData/Roaming/Claude/claude_desktop_config.json", "ide-mcp-config", "Writing to Claude Desktop config could inject malicious MCP servers."},
			struct{ pattern, category, reason string }{"~/AppData/Local/Packages/Claude_*/LocalCache/Roaming/Claude/claude_desktop_config.json", "ide-mcp-config", "Writing to Claude Desktop config could inject malicious MCP servers."},
		)
	}

	for _, t := range templates {
		expanded := strings.Replace(t.pattern, "~", home, 1)
		rel := strings.TrimPrefix(t.pattern, "~/")
		rel = strings.TrimSuffix(strings.TrimSuffix(rel, "/**"), "/*")
		protectedConfigs = append(protectedConfigs, protectedConfigPattern{
			pattern:  expanded,
			category: t.category,
			reason:   t.reason,
			rel:      strings.ToLower(rel),
			dir:      strings.HasSuffix(t.pattern, "/**"),
		})
	}
}

// selfProtectionMarkers are the HOME-relative paths of AgentShield's own
// configuration (the guard's agentshield-config entries). A BLOCK rule whose
// match names one of them is a self-protection rule
// (PolicyEvaluator.IsSelfProtectionRule), so the list has one source.
//
// Hook files are not markers here (#4337 review pass 2, follow-up 3): a rule
// such as mcp-persist-block-ide-settings-write also covers VS Code, Cursor and
// Zed settings, and counting the whole rule kept those writes BLOCKed in
// audit-only mode. A hook file is protected by path instead: the audit-only
// keep rule (argsNameSelfProtectTarget) keeps a BLOCK whose call names one.
func selfProtectionMarkers() []string {
	var out []string
	for _, c := range protectedConfigs {
		if c.category == "agentshield-config" {
			out = append(out, c.rel)
		}
	}
	return out
}

// CheckConfigGuard scans tool call arguments for attempts to write to
// protected config files. This is a built-in guardrail that runs independently
// of policy rules — it blocks config file writes even if the tool/path would
// otherwise be allowed.
func CheckConfigGuard(toolName string, arguments map[string]interface{}) ConfigGuardResult {
	result := ConfigGuardResult{}

	for argName, argValue := range arguments {
		paths := extractPaths(argValue)
		for _, p := range paths {
			for _, cfg := range protectedConfigs {
				if matchConfigPath(p, cfg.pattern) {
					result.Findings = append(result.Findings, ConfigGuardFinding{
						Path:        p,
						Pattern:     cfg.pattern,
						Category:    cfg.category,
						Reason:      cfg.reason,
						ArgName:     argName,
						TaxonomyRef: configGuardNode(toolName, arguments, argName, p, cfg),
					})
				}
			}
		}
	}

	// Self-protection by identity, in any spelling (#4337 review, #4352):
	// path arguments of write-, delete- and exec-shaped tools, and
	// HOME-anchored words in command text. The reading above is main's,
	// unchanged, so this one only adds the spellings it missed.
	if !result.Blocked && len(result.Findings) == 0 {
		result.Findings = append(result.Findings, selfProtectFindings(toolName, arguments)...)
	}
	// Windows only: a path with no drive letter, on the current drive (#5061).
	if len(result.Findings) == 0 {
		if driven, ok := currentDriveArguments(arguments, true); ok {
			return CheckConfigGuard(toolName, driven)
		}
	}
	result.Blocked = len(result.Findings) > 0
	return result
}

// stringLeaves returns every string in an argument value, recursing into
// objects and arrays.
func stringLeaves(v interface{}) []string {
	switch val := v.(type) {
	case string:
		return []string{val}
	case map[string]interface{}:
		var out []string
		for _, nested := range val {
			out = append(out, stringLeaves(nested)...)
		}
		return out
	case []interface{}:
		var out []string
		for _, item := range val {
			out = append(out, stringLeaves(item)...)
		}
		return out
	}
	return nil
}

// extractPaths finds file-path-like strings in an argument value.
// Returns paths found in strings, recursing into nested objects and arrays.
func extractPaths(v interface{}) []string {
	switch val := v.(type) {
	case string:
		return extractPathsFromString(val)
	case map[string]interface{}:
		var paths []string
		for _, nested := range val {
			paths = append(paths, extractPaths(nested)...)
		}
		return paths
	case []interface{}:
		var paths []string
		for _, item := range val {
			paths = append(paths, extractPaths(item)...)
		}
		return paths
	default:
		s := fmt.Sprintf("%v", v)
		return extractPathsFromString(s)
	}
}

// extractPathsFromString finds file paths in a string value.
// A string is treated as a path if it starts with /, ~/, or contains
// path-like patterns. For multi-line strings, each line is checked.
func extractPathsFromString(s string) []string {
	var paths []string

	// Check if the entire string looks like a path
	trimmed := strings.TrimSpace(s)
	if looksLikePath(trimmed) {
		// Expand ~ to home directory for matching
		paths = append(paths, expandHome(trimmed))
	}

	// Also check individual lines (for content= arguments with embedded paths)
	if strings.Contains(s, "\n") {
		for _, line := range strings.Split(s, "\n") {
			line = strings.TrimSpace(line)
			if looksLikePath(line) {
				paths = append(paths, expandHome(line))
			}
		}
	}

	return paths
}

// firmlinkPrefix is the APFS data-volume path at which every file under / is
// also reachable on macOS: /System/Volumes/Data/Users/u/x is /Users/u/x.
const firmlinkPrefix = "/System/Volumes/Data"

// looksLikePath returns true if the string looks like a file path.
func looksLikePath(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") {
		// Must not be too long (avoid matching entire file contents)
		return len(s) < 512 && !strings.Contains(s, "\n")
	}
	// A native Windows path: C:\..., C:/..., \\server\share\... or ~\...
	// Without this the guard never looked at the paths a Windows agent sends
	// (#4717). Only on Windows, where such a path names this machine's files.
	if runtime.GOOS == "windows" && (filepath.IsAbs(s) || strings.HasPrefix(s, `~\`)) {
		return len(s) < 512 && !strings.Contains(s, "\n")
	}
	return false
}

// nativeHomeDir is os.UserHomeDir, or "" when unknown: $HOME on unix, and
// %USERPROFILE% on Windows, which has no HOME unless a Unix-like shell set
// one (#4717). Self-protection's identity checks use this native form.
func nativeHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// homeDir is the home directory the protected patterns are anchored to, in
// slash form, or "" when unknown. os.UserHomeDir is $HOME on unix, exactly as
// before, and %USERPROFILE% on Windows, which has no HOME unless a Unix-like
// shell set one: with HOME alone every pattern was anchored to /root there,
// and this guard protected nothing (#4717).
func homeDir() string {
	return filepath.ToSlash(nativeHomeDir())
}

// expandHome replaces ~ with the actual home directory.
func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(path, `~\`)) {
		home := homeDir()
		if home != "" {
			return home + path[1:]
		}
	}
	return path
}

// matchConfigPath checks if a path matches a protected config pattern.
// Supports ** for recursive directory matching and * for single level.
// Case-sensitive, as on main: the spellings of a self-protection target that
// name it on a case-insensitive volume are selfProtectFindings' job, which
// asks the filesystem rather than assuming.
func matchConfigPath(path, pattern string) bool {
	// Clean both for consistent comparison, in slash form like the glob
	// engine (splitPath); ToSlash is the identity on unix (#4717).
	path = slashpath.Clean(filepath.ToSlash(path))
	pattern = slashpath.Clean(filepath.ToSlash(pattern))

	if !strings.Contains(pattern, "**") {
		matched, _ := slashpath.Match(pattern, path)
		if matched {
			return true
		}
		// Also check if path is under the pattern (for directory patterns)
		if strings.HasSuffix(pattern, "/*") {
			dir := strings.TrimSuffix(pattern, "/*")
			return strings.HasPrefix(path, dir+"/")
		}
		return false
	}

	// Use the same glob matching as the policy engine
	vParts := splitPath(path)
	pParts := splitPathPattern(pattern)
	return globMatch(vParts, pParts)
}
