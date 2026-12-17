package shellparse

import "strings"

// gitValueGlobalOptions are git's global options that take their value as the
// NEXT word (git(1) SYNOPSIS: `-C <path>`, `-c <name>=<value>`; git.c also
// accepts `--git-dir`, `--work-tree`, `--namespace` and `--config-env` with a
// separate-word value). `--opt=value` and flag-only globals (`--no-pager`,
// `-p`, `--bare`) need nothing: the parser already leaves the subcommand where
// the rules read it.
var gitValueGlobalOptions = map[string]bool{
	"-C": true, "-c": true,
	"--git-dir": true, "--work-tree": true, "--namespace": true, "--config-env": true,
}

// StripGitGlobalOptions returns command with every `-C <path>` / `-c k=v` style
// global option (and its value word) removed from a git invocation, or "" when
// the command has none (or does not parse). `git -C /repo commit -n` becomes
// `git commit -n` (#4623).
//
// The parser takes the first positional word as git's subcommand, so a global
// option whose value is a separate word shifts the real subcommand one slot
// right and every rule keyed on `subcommand: commit` stops reading it. The
// rewrite is a READING of the same argv, not a replacement: the caller
// (policy.Engine.EvaluateQuotedFlags) evaluates it as a SECOND reading and
// keeps it only when strictly more restrictive. Every other byte is kept as
// written: spans are cut from the original text, not re-printed.
//
// Since #5297 the walk is shared with the other subcommand programs
// (subcommand_global_options.go); for git it is the #4623 walk unchanged,
// which TestStripGitGlobalOptions_SameAsMain4623 checks against a verbatim
// copy of the #4623 function.
func StripGitGlobalOptions(command string) string {
	if !strings.Contains(command, "git") {
		return ""
	}
	spans, ok := globalOptionSpans(command, true, false)
	if !ok {
		return ""
	}
	return cutGlobalOptionSpans(command, spans)
}
