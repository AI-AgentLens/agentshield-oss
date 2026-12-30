package policy

import (
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// GroupWordListMode selects how an evaluation treats a brace group whose
// item is quoted or an expansion, and a glob group around literal text
// (#5433).
type GroupWordListMode int

const (
	// GroupWordListStricter is production: evaluate as written and, for a
	// command carrying such a group, again with each group rewritten into
	// the word list the shell produces (shellparse.GroupWordList); keep the
	// rewritten reading only when strictly more restrictive.
	GroupWordListStricter GroupWordListMode = iota
	// GroupWordListOff evaluates as written only, byte for byte pre-#5433.
	GroupWordListOff
	// GroupWordListOn is the rewritten reading alone. Diagnostics and tests
	// only: on its own it carries no guarantee of being at least as strict
	// as Off.
	GroupWordListOn
)

// EvaluateGroupWordList is evaluateReadings: it sits between the dry run
// and the reading tree (LeadingComment and every layer below), beside the
// tree, not nested in it.
//
// # The bypass
//
// bash and zsh expand `cat ~/.{ssh,' '}/work_laptop_key` to
// `cat ~/.ssh/work_laptop_key ~/.' '/work_laptop_key`, and a glob group
// matches its text (`~/.@(ssh)/k` in bash with extglob, `~/.(ssh)/k` in
// zsh), so the key is read. #5413 and #5416 gave the text rules those
// spellings as alternatives. The path check, the structural rules and the
// dataflow rules read the parse, where Parse's word-list rewrite
// (shellparse.NormalizeBraceWordList) scans only unquoted literal runs and
// resolves no glob group, so they never saw the path: a private-key read
// decided ALLOW (ts-allow-readonly) and `rm -rf ~/.{agentshield,' '}`
// AUDIT naming no rule.
//
// # The guarantee
//
// The construction of #3991 and #4873: the as-written evaluation is
// untouched, the rewritten reading is a second evaluation with its own
// parse and argv paths, and it replaces the as-written result only when
// strictly more restrictive (stricterOf; an equal decision keeps
// the as-written record, and a plain AUDIT tie adds the reading's other rules
// after it). The tree, the all-rewrites
// pass included, is main's byte for byte.
//
// Teaching NormalizeBraceWordList to cross a quoted part was rejected:
// Parse applies it as a replacement, so every structural rule would read a
// different text, and a rewrite in place is not additive (#4540).
//
// The reading resolves exactly the groups the text alternatives already
// resolve (the same scanners), so it adds no shell semantics of its own.
//
// # Cost: one evaluation, beside the tree (ADR-015)
//
// The reading runs only when the command has such a group: a command with
// no `{` and `,` and no `(` glued to word text pays a byte scan; one with
// them pays one or two parses, and one more evaluation only when a group is
// found. That evaluation spends the whole ADR-005 budget up front, so no
// other layer rewrites the word list: one leaf evaluation of a text that no
// longer holds the group (so it pays none of #5417's whole-text brace and
// glob copies), never a subtree, and it is not on the all-rewrites pass.
//
// A first version nested it as a layer between PrivateAlias and
// QuotedCommandWords. On a crafted command holding a group that cost 18
// more evaluations (stacked ceiling 55 -> 73) and up to 16% more time, so a
// command that BLOCKs on main could reach the hook budget's AUDIT a little
// shorter than on main (#4772's class). As one leaf it costs 1 (55 -> 56),
// within timing noise of main.
//
// What it does not reach: a group combined with another evasion that only
// a second reading undoes (`"cat" ~/.{ssh,' '}/<key>`: the quoted command
// word stays quoted in the word list). Those decide as on main, never lower.
func (e *Engine) EvaluateGroupWordList(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode GroupWordListMode) EvalResult {
	reading := ""
	if mode != GroupWordListOff {
		reading = shellparse.GroupWordList(command)
	}
	if reading == "" {
		return e.evaluateReadingTree(command, paths, parsed, cwd)
	}
	n := normalize.NormalizeCommand(reading, cwd)
	listPaths := n.Paths
	if paths == nil {
		listPaths = nil
	}
	list := func() EvalResult {
		child := *e
		child.readingsUsed = maxRewritesPerPath
		r := child.EvaluateLeadingComment(reading, listPaths, n.Parsed, cwd, LeadingCommentSkip)
		r.readingsCut = false
		return r
	}
	if mode == GroupWordListOn {
		return list()
	}
	return stricterOf(e.evaluateReadingTree(command, paths, parsed, cwd), list)
}
