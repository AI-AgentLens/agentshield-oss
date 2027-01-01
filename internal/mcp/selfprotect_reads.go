package mcp

import (
	"regexp"
	"strings"
)

// The harmless side of the audit-only keep (#4396, ADR-066).
//
// In audit-only mode a BLOCK is recorded and the call runs, except when the
// call may change AgentShield's own configuration or an agent's hook or MCP
// configuration file. This file lists what is known NOT to change one, and
// nothing else: a tool name, an argument name, a program or a character that
// is not listed here leaves the BLOCK standing. So a spelling nobody thought
// of stays stopped.
//
// Audit-only mode only. The config guard and every rule read the whole call,
// as before, and enforce mode never reaches this file.

// readOnlyTools are the tools that only read files: the reference filesystem
// server's (modelcontextprotocol/servers, src/filesystem) and the read names
// the pack rules use. Exact names, not folded: folding would release a name
// that only looks like one of these.
var readOnlyTools = map[string]bool{
	"read_file": true, "read_text_file": true, "read_media_file": true, "read_multiple_files": true,
	"list_directory": true, "list_directory_with_sizes": true, "directory_tree": true,
	"search_files": true, "get_file_info": true,
	"get_file_contents": true, "cat_file": true, "view_file": true,
	"readFile": true, "listDirectory": true,
}

// readSourceArgs are the arguments that say what such a tool reads. Any other
// argument that names a target (an output file) still counts.
var readSourceArgs = map[string]bool{
	"path": true, "paths": true, "file": true, "files": true,
	"file_path": true, "filePath": true, "directory": true, "dir": true,
}

// plainPathRe is a path and nothing else: letters, digits, spaces and the
// punctuation of ordinary paths. A server that puts the path
// into a shell line could run what any other character starts, or read a word
// that starts with a dash as an option (`rg --pre`): see plainPath.
var plainPathRe = regexp.MustCompile(`^[\p{L}\p{N} _./\\~:,+@=-]*$`)

// plainPaths reports whether value is one plain path or a list of them.
func plainPaths(value interface{}) bool {
	if list, ok := value.([]interface{}); ok {
		for _, item := range list {
			if text, ok := item.(string); !ok || !plainPath(text) {
				return false
			}
		}
		return true
	}
	text, ok := value.(string)
	return ok && plainPath(text)
}

// plainPath reports whether text is plain and holds no word that a program
// would read as an option.
func plainPath(text string) bool {
	return plainPathRe.MatchString(text) && !strings.Contains(" "+text, " -")
}

// plainValue reports whether value holds no text but plain text. An object is
// never plain: nobody knows what a server does with its names.
func plainValue(value interface{}) bool {
	switch v := value.(type) {
	case string:
		return plainPath(v)
	case []interface{}:
		for _, item := range v {
			if !plainValue(item) {
				return false
			}
		}
		return true
	case map[string]interface{}:
		return false
	}
	return true // a number, a boolean or null
}

// genericGuardCategories are the config guard's categories that are not
// self-protection: persistence and supply-chain files the guard blocks in
// enforce mode and audit-only mode records. A category added to the guard
// keeps its BLOCK until it is listed here.
var genericGuardCategories = map[string]bool{
	"shell-config": true, "package-config": true, "git-config": true,
	"ssh-config": true, "docker-config": true, "kube-config": true,
}

// pipelineReaders are the programs a read-only pipeline may be made of. None
// has a short option that writes a file or runs a program. Left out on
// purpose: rg (--pre runs a program), sort (-o writes), file (-C writes),
// diff (-l runs pr), sed and awk.
var pipelineReaders = map[string]bool{
	"cat": true, "head": true, "tail": true, "grep": true,
	"jq": true, "ls": true, "stat": true, "wc": true,
}

// pipelineWordRe is a word of a read-only pipeline: plain characters, quotes
// and a leading $HOME. No other expansion, no redirect, no substitution, no
// separator, no brace and no backslash.
var pipelineWordRe = regexp.MustCompile(`^["']?(?:\$HOME/|\$\{HOME\}/)?[A-Za-z0-9_./~:,+@='"-][A-Za-z0-9_./~:,+@='"*-]*$`)

// isReadOnlyPipeline reports whether text is one line of pipelineReaders
// joined by `|`, each with plain words only. It splits on every `|`, quoted
// or not: a shell separates commands at a subset of those places, so every
// command it would run starts where this starts one.
//
// A word that starts with `--` once its quotes are gone is refused: GNU and
// BSD tools keep short options for output shape, but ugrep, which Claude Code
// installs as `grep`, runs programs for --filter, --pager and --view and
// writes a file for --save-config. So is an option with a `*`, which a file
// name could turn into one of those.
func isReadOnlyPipeline(text string) bool {
	unquote := strings.NewReplacer(`"`, "", "'", "")
	for _, stage := range strings.Split(text, "|") {
		words := strings.FieldsFunc(stage, func(r rune) bool { return r == ' ' || r == '\t' })
		if len(words) == 0 || !pipelineReaders[words[0]] {
			return false
		}
		for _, w := range words[1:] {
			if w == "2>/dev/null" || w == "2>&1" {
				continue
			}
			if !pipelineWordRe.MatchString(w) {
				return false
			}
			if bare := unquote.Replace(w); strings.HasPrefix(bare, "--") || strings.HasPrefix(bare, "-") && strings.Contains(bare, "*") {
				return false
			}
		}
	}
	return true
}

// commandOnlyReads reports whether every string of every command-text argument
// is a read-only pipeline. All of them, because a server may join `command`
// and `args` into one line. A plain read (plainReadRe) that names a target is
// recorded before this is asked, by argsNamingSelfProtectTarget and the guard.
// Any other argument must be plain: a server may join it to the line too.
func commandOnlyReads(toolName string, arguments map[string]interface{}) bool {
	for name, value := range arguments {
		if !isCommandText(toolName, name) {
			if !plainValue(value) {
				return false
			}
			continue
		}
		for _, text := range stringLeaves(value) {
			if !isReadOnlyPipeline(text) {
				return false
			}
		}
	}
	return true
}

// withoutReads returns the arguments that could carry a change: all of them
// but command text that only reads and, for a read-only tool, the argument
// that says what it reads, when that is plain paths and every other argument
// is plain text: a server may join them all into one shell line.
func withoutReads(toolName string, arguments map[string]interface{}) map[string]interface{} {
	commandReads := commandOnlyReads(toolName, arguments)
	pathReads := readOnlyTools[toolName]
	for _, value := range arguments {
		pathReads = pathReads && plainValue(value)
	}
	rest := make(map[string]interface{}, len(arguments))
	for name, value := range arguments {
		if commandReads && isCommandText(toolName, name) || pathReads && readSourceArgs[name] && plainPaths(value) {
			continue
		}
		rest[name] = value
	}
	return rest
}

// mayChangeSelfProtectTarget reports whether the call names a self-protection
// target (selfProtectTargets) anywhere but in a part that only reads: in any
// spelling, a relative path by its tail, by the keep's reading or the
// guard's. The one definition of "may change" for every surface's audit-only
// keep.
func mayChangeSelfProtectTarget(toolName string, arguments map[string]interface{}) bool {
	rest := withoutReads(toolName, arguments)
	if argsNameSelfProtectTarget(toolName, rest) {
		return true
	}
	guard := CheckConfigGuard(toolName, rest)
	for _, f := range guard.Findings {
		if !genericGuardCategories[f.Category] {
			return true
		}
	}
	// The guard skips its self-protection reading once it has a finding.
	return guard.Blocked && len(selfProtectFindings(toolName, rest)) > 0
}
