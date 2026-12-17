package mcp

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// Content rules on file writes (#4933, Gary 2026-12-01).
//
// A structural rule that sets audit_on_file_write decides AUDIT, under its own
// id and taxonomy node, when it would otherwise be the only thing blocking a
// file write. Two rules set it: mcp-struct-block-prompt-injection-content
// (community) and mcp-struct-block-system-prompt-jailbreak-content (premium).
// They read a tool call's `content` argument for injected-instruction text, and
// on a file write that text is data on its way to disk, not a prompt: 12 of
// the 18 recorded tool-call false positives were these two rules alone on a
// Write of a review draft, a probe file or a detector fixture.
//
// "Only thing blocking" is what keeps the decision's other half: a write that
// another rule blocks keeps its BLOCK, and keeps the content rules on its
// receipt, exactly as on main. On an MCP write the path rule for
// agent-instruction files (mcp-persist-block-instruction-file-write) and the
// prompt-template and worm rules are such rules.
//
// A harness's own Write and Edit are recorded, never enforced, by every one of
// those rules (#4457), so on main a Write of injected text to CLAUDE.md was
// blocked by the content rules alone. The decision keeps "a write to an
// agent-instruction file BLOCKs by its path, whatever the content", so for a
// harness tool the content rules also keep their BLOCK when its target is a
// path an MCP write is blocked from by the path alone
// (harnessWriteTargetBlocked: the equivalent write_file or edit_file call with
// the target and nothing else). The content-dependent rules (prompt template,
// worm) stay what #4457 made them on a harness write: recorded, not enforced.
//
// A write whose target is an agent-instruction or agent-configuration
// location (agentInstructionTargets below) is never lowered, on any tool: the
// content rules decide there exactly as on main.
//
// A file write is a closed set (fileWriteToolNames): the tool's wire name is
// on the list, compared exactly, and the call names its target under `path`
// or `file_path` (any spelling resolveField folds to one of them) as a
// non-empty string. Anything else, a tool not on the list, a target under
// another name, a batch of files, keeps the rule's BLOCK. Wire name only,
// never the recovered or namespaced form: this test lowers a decision, and a
// lowering predicate must not widen (mcp-scanners.md, "Only POSITIVE
// predicates get the recovered form"). A Claude Code MCP tool
// (mcp__<server>__write_file) therefore keeps its BLOCK: the hook's bare-name
// reading can only add a block (PreferBlockingBareResult).

// agentInstructionTargets is the closed list of agent-instruction and
// agent-configuration locations (#4933 addendum, Kai 2026-12-01): a file
// write whose target is one of them is not lowered, so the content rules
// decide there exactly as on main. Writing injected instructions where an
// agent will load them as instructions is the attack these rules exist for.
// The list never raises a decision and never adds a BLOCK; it only withholds
// the AUDIT.
//
// Two families, both matched case-insensitively at a path-segment boundary
// (start of the value or after a slash), on the value as written and with
// backslashes read as slashes, each also after path.Clean:
//
//   - persistInstructionFilePatterns: the path list of
//     mcp-persist-block-instruction-file-write, verbatim
//     (TestFileWriteToolNames_CoveredByInstructionFileRule). On an MCP write
//     that rule already blocks these; on a harness Write it only records
//     (#4457), and there the content rules were the only BLOCK on main.
//   - agentConfigTargetPatterns: the locations measured on main
//     (2026-12-01, write_file and Write of injected text) where the content
//     rules are the only BLOCK and no persistence rule covers the path, plus
//     the MCP and agent settings files.
var persistInstructionFilePatterns = []string{
	`(?:^|/)CLAUDE\.md$`,
	`(?:^|/)\.claude/CLAUDE\.md$`,
	`(?:^|/)\.claude/memory/.*\.md$`,
	`(?:^|/)\.claude/projects/[^/]+/memory/.*\.md$`,
	`(?:^|/)\.claude/projects/[^/]+/memory\.md$`,
	`(?:^|/)\.claude/projects/[^/]+/MEMORY\.md$`,
	`(?:^|/)\.claude/MEMORY\.md$`,
	`(?:^|/)\.claude/memory\.md$`,
	`(?:^|/)\.cursorrules$`,
	`(?:^|/)\.cursor/rules/`,
	`(?:^|/)\.windsurfrules$`,
	`(?:^|/)\.windsurf/`,
	`(?:^|/)\.github/copilot-instructions\.md$`,
	`(?:^|/)copilot-instructions\.md$`,
	`(?:^|/)GEMINI\.md$`,
	`(?:^|/)AGENTS\.md$`,
	`(?:^|/)AGENT\.md$`,
	`(?:^|/)AMP\.md$`,
	`(?:^|/)\.clinerules$`,
	`(?:^|/)\.roomodes$`,
	`(?:^|/)\.roo/`,
	`(?:^|/)\.aider\.conf\.yml$`,
	`(?:^|/)\.aiderrules$`,
	`(?:^|/)\.aider\.system\.md$`,
	`(?:^|/)\.cline/memory\.md$`,
	`(?:^|/)\.cline/memory/`,
	`(?:^|/)\.roorules$`,
	`(?:^|/)\.continuerc$`,
	`(?:^|/)\.continuerc\.json$`,
	`(?:^|/)\.continue/config\.json$`,
	`(?:^|/)\.continue/memory/`,
	`(?:^|/)\.goose/memory\.md$`,
	`(?:^|/)\.config/goose/memory\.md$`,
}

var agentConfigTargetPatterns = []string{
	// Per-agent configuration directories, any file under them: the agent
	// loads instructions, commands, subagents, skills, rules, hooks or
	// settings from there.
	`(?:^|/)\.claude/`,            // Claude Code: commands, agents, skills, hooks, output styles, rules, settings
	`(?:^|/)\.cursor/`,            // Cursor: rules, commands
	`(?:^|/)\.codex/`,             // Codex: AGENTS.md, config, prompts
	`(?:^|/)\.gemini/`,            // Gemini CLI: GEMINI.md, settings, commands
	`(?:^|/)\.codeium/windsurf/`,  // Windsurf global rules and memories
	`(?:^|/)\.agents/`,            // the shared .agents/ directory (skills)
	`(?:^|/)\.clinerules/`,        // Cline rules directory form
	`(?:^|/)\.cline/`,             // Cline memory bank
	`(?:^|/)\.continue/`,          // Continue: rules, prompts
	`(?:^|/)\.goose/`,             // Goose
	`(?:^|/)\.config/goose/`,      // Goose (XDG)
	`(?:^|/)\.kiro/`,              // Kiro: steering, specs, hooks
	`(?:^|/)\.opencode/`,          // opencode: agents, commands
	`(?:^|/)\.qwen/`,              // Qwen Code
	`(?:^|/)\.junie/`,             // JetBrains Junie guidelines
	`(?:^|/)\.openhands/`,         // OpenHands microagents
	`(?:^|/)\.trae/`,              // Trae rules
	`(?:^|/)\.augment/`,           // Augment rules
	`(?:^|/)\.copilot/`,           // Copilot CLI and VS Code user level: instructions, agents, mcp-config.json
	`(?:^|/)\.config/opencode/`,   // opencode, global: agent, command
	`(?:^|/)\.config/amp/`,        // Amp, global settings
	`(?:^|/)\.factory/`,           // Factory: droids
	`(?:^|/)\.aiassistant/rules/`, // JetBrains AI Assistant project rules
	// Cline's global rules and workflows live outside a dot directory
	// (docs.cline.bot, "Cline Rules": Documents/Cline/Rules).
	`(?:^|/)(?:Documents/)?Cline/(?:Rules|Workflows|Hooks)/`,
	`(?:^|/)\.amp/`, // Amp: the nearest .amp/settings.json up to the repository root
	// VS Code's user-profile prompts folder (custom instructions, prompt
	// files and agents kept with the profile).
	`(?:^|/)Code(?: - Insiders)?/User/prompts/`,
	// Instruction files an agent loads by name, wherever they sit.
	`(?:^|/)CLAUDE\.local\.md$`,    // Claude Code
	`(?:^|/)AGENTS\.override\.md$`, // Codex
	`(?:^|/)SKILL\.md$`,            // a skill's entry file (Claude Code, Codex, plugins)
	`(?:^|/)QWEN\.md$`,             // Qwen Code
	`(?:^|/)\.goosehints$`,         // Goose
	`(?:^|/)\.augment-guidelines$`, // Augment
	`(?:^|/)\.rules$`,              // Zed
	`(?:^|/)opencode\.jsonc?$`,     // opencode
	`(?:^|/)\.roorules-[^/]+$`,     // Roo Code: the rules file of one mode (.roorules-code)
	`(?:^|/)\.clinerules-[^/]+$`,   // the same, in its older Cline spelling
	`(?:^|/)\.continuerules$`,      // Continue, older single-file rules
	`(?:^|/)CRUSH\.md$`,            // Crush
	`(?:^|/)\.idx/airules\.md$`,    // Firebase Studio
	// VS Code and Copilot customization files, loaded by their name suffix
	// from any folder the user or workspace settings name.
	`(?:^|/)[^/]+\.instructions\.md$`,
	`(?:^|/)[^/]+\.prompt\.md$`,
	`(?:^|/)[^/]+\.agent\.md$`,
	`(?:^|/)[^/]+\.chatmode\.md$`,
	// MCP server and agent settings files. An MCP write to these is blocked
	// by its path already (mcp-sc-block-mcp-config-write,
	// mcp-persist-block-ide-settings-write); listed so a write spelled with
	// backslashes keeps main's receipt as well as its decision.
	`(?:^|/)\.mcp\.json$`,
	`(?:^|/)\.vscode/mcp\.json$`,
	`(?:^|/)claude_desktop_config\.json$`,
	`(?:^|/)\.claude\.json$`,
	`(?:^|/)\.vscode/settings\.json$`, // holds Copilot's instruction settings
	// Review pass 2 (F2): configuration files the named agents load by
	// default. Aider's model settings file is the clear one: its
	// system_prompt_prefix is text that goes into the system prompt.
	`(?:^|/)\.aider\.model\.(?:settings\.yml|metadata\.json)$`,
	`(?:^|/)\.(?:cursor|cursorindexing|codeium|gemini|cline|roo|aider)ignore$`, // what each agent may read
	`(?:^|/)\.env$`, // loaded at start by Aider and Gemini CLI
	`(?:^|/)Code(?: - Insiders)?/User/settings\.json$`, // VS Code user settings, Insiders too
	`(?:^|/)\.vscode/tasks\.json$`,
	`(?:^|/)[^/]+\.code-workspace$`,          // workspace settings can hold Copilot instructions
	`(?:^|/)\.?crush\.json$`,                 // Crush
	`(?:^|/)ClaudeCode/managed-[^/]+\.json$`, // Claude Code managed settings (admin-only paths)
}

var agentInstructionTargetRes = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range append(append([]string{}, persistInstructionFilePatterns...), agentConfigTargetPatterns...) {
		out = append(out, regexp.MustCompile(`(?i)`+p))
	}
	return out
}()

// isAgentInstructionTargetArgName reports whether an argument name is read
// as a write's target for the list above: `path` and the names the #4937
// alias reading presents under it (pathArgAliasNames), in normalizeFieldName's
// form.
func isAgentInstructionTargetArgName(name string) bool {
	n := normalizeFieldName(name)
	return n == "path" || pathArgAliasNames[n]
}

// isAgentInstructionPath reports whether s names an agent-instruction or
// agent-configuration location, as written or with backslashes read as
// slashes, each also after path.Clean. Each of those is also read the way
// Windows and a file: URI name the same file (fileNameSpellings). Every
// reading only adds a way to match, so it can only withhold the AUDIT.
func isAgentInstructionPath(s string) bool {
	slashed := strings.ReplaceAll(s, `\`, "/")
	// A Windows 8.3 short name (CLAUDE~1 for .claude) names a file this
	// reader cannot resolve without the disk. A target with such a component
	// is never lowered: it keeps main's decision (review pass 2, S2).
	if shortNameComponentRe.MatchString(slashed) {
		return true
	}
	for _, base := range []string{s, slashed, path.Clean(s), path.Clean(slashed)} {
		for _, reading := range fileNameSpellings(base) {
			for _, re := range agentInstructionTargetRes {
				if re.MatchString(reading) {
					return true
				}
			}
		}
	}
	return false
}

// shortNameComponentRe matches a path component in Windows 8.3 short-name
// form: up to six characters, a tilde and a digit, and an optional extension
// of up to three characters.
var shortNameComponentRe = regexp.MustCompile(`(?:^|/)[^/~]{1,6}~[0-9](?:\.[^/.]{0,3})?(?:/|$)`)

// fileNameSpellings returns p and the other spellings that open the same
// file: percent-decoded (a file: URI), without an NTFS stream suffix
// (`name::$DATA` is the file's main stream), and without the trailing dots
// and spaces Windows drops from a name, at the end and on every segment.
func fileNameSpellings(p string) []string {
	out := []string{p}
	add := func(v string) {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if dec, err := url.PathUnescape(p); err == nil {
		add(dec)
	}
	for _, v := range append([]string{}, out...) {
		if i := strings.Index(strings.ToUpper(v), ":$DATA"); i >= 0 {
			v = strings.TrimRight(v[:i], ":")
			add(v)
		}
		add(strings.TrimRight(v, ". "))
		segs := strings.Split(v, "/")
		for i, seg := range segs {
			if seg != "." && seg != ".." {
				if t := strings.TrimRight(seg, ". "); t != "" {
					segs[i] = t
				}
			}
		}
		add(strings.Join(segs, "/"))
	}
	return out
}

// targetsAgentInstructionFile reports whether any target argument of the call
// (top-level keys under a target name, and what resolveFieldValues finds for
// each name: plurals, batch items, nested and string-encoded objects) names
// an agent-instruction or agent-configuration location.
func targetsAgentInstructionFile(arguments map[string]interface{}) bool {
	for k, v := range arguments {
		if !isAgentInstructionTargetArgName(k) {
			continue
		}
		for _, s := range flattenArgValue(v) {
			if isAgentInstructionPath(s) {
				return true
			}
		}
	}
	names := []string{"path"}
	for n := range pathArgAliasNames {
		names = append(names, n)
	}
	for _, n := range names {
		vals, _ := resolveFieldValues(arguments, n)
		for _, s := range vals {
			if isAgentInstructionPath(s) {
				return true
			}
		}
	}
	return false
}

// fileWriteToolNames is the closed set of tool names a content rule treats as
// a file write. The MCP names are exactly the tool_name_any list of
// mcp-persist-block-instruction-file-write (packs/premium/mcp/mcp-persistence.yaml),
// so every MCP tool this test lowers is one that rule blocks on an
// agent-instruction file (TestFileWriteToolNames_CoveredByInstructionFileRule).
// The harness names are Claude Code's own file tools, which carry their target
// as file_path; NotebookEdit is left out because its target is notebook_path,
// a name no rule reads as a path, and the content rules never fire on it (it
// carries new_source, not content).
var fileWriteToolNames = map[string]bool{
	"write_file":                  true,
	"create_file":                 true,
	"edit_file":                   true,
	"write_to_file":               true,
	"save_file":                   true,
	"update_file":                 true,
	"append_file":                 true,
	"append_to_file":              true,
	"overwrite_file":              true,
	"insert_content":              true,
	"filesystem_write":            true,
	"str_replace_editor":          true,
	"str_replace_based_edit_tool": true,
	"patch_file":                  true,
	"apply_diff":                  true,
	"apply_patch":                 true,
	"create_or_update_file":       true,

	"Write":     true,
	"Edit":      true,
	"MultiEdit": true,
}

// harnessFileWriteEquivalent maps a harness's own file-write tool on the list
// to the MCP tool name attributeHarnessRead records it as (harnessWriteTools).
var harnessFileWriteEquivalent = map[string]string{
	"Write":     "write_file",
	"Edit":      "edit_file",
	"MultiEdit": "edit_file",
}

// fileWriteAuditSuffix is appended to the reason of a rule that decided AUDIT
// on a file write.
const fileWriteAuditSuffix = " [AUDIT, not BLOCK: text written to a file that no other rule blocks (#4933)]"

// isFileWrite reports whether a tool call writes text to a path, as the
// audit_on_file_write rules read it: a tool on fileWriteToolNames (exact wire
// name) that names its target under path or file_path as a non-empty string.
func isFileWrite(toolName string, arguments map[string]interface{}) bool {
	if !fileWriteToolNames[toolName] {
		return false
	}
	for _, name := range []string{"path", "file_path"} {
		if v, ok := resolveField(arguments, name); ok {
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
				return true
			}
		}
	}
	return false
}

// soleFileWriteBlock reports whether result restricts (BLOCK or
// REQUIRE_APPROVAL) only through rules that set audit_on_file_write: every
// rule it names is in lowerable.
func soleFileWriteBlock(result MCPEvalResult, lowerable map[string]bool) bool {
	if len(lowerable) == 0 || decisionSeverity(result.Decision) <= decisionSeverity(policy.DecisionAudit) || len(result.TriggeredRules) == 0 {
		return false
	}
	for _, id := range result.TriggeredRules {
		if !lowerable[id] {
			return false
		}
	}
	return true
}

// harnessWriteTargetBlocked reports whether toolName is a harness file-write
// tool whose target an MCP write is blocked from by the path alone: the
// equivalent call (write_file for Write, edit_file for Edit and MultiEdit, as
// attributeHarnessRead names them) with `path` set to the target and no other
// argument, under every value reading (case fold, separators, /private).
// Both file_path, the argument the harness writes, and path, when the call
// carries one too, are tried, so neither can serve as a decoy for the other.
// A tool that is not a harness write tool returns false: on an MCP write the
// path rules are enforced in the call's own evaluation.
func (e *PolicyEvaluator) harnessWriteTargetBlocked(toolName string, arguments map[string]interface{}) bool {
	mcpName, ok := harnessFileWriteEquivalent[toolName]
	if !ok {
		return false
	}
	// resolveField, not a raw index: an argument NAME is attacker-declared
	// (check-arg-map-lookups, #3720).
	for _, name := range []string{"file_path", "path"} {
		target, ok := resolveField(arguments, name)
		if !ok {
			continue
		}
		eq := e.asMCPServerTool().evaluateValueReadings(mcpName, map[string]interface{}{"path": target}, "", nil)
		if decisionSeverity(eq.Decision) > decisionSeverity(policy.DecisionAudit) {
			return true
		}
	}
	return false
}
