package policy

import (
	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// EnvAssignmentMode selects how an evaluation treats a command run through
// env, `env [options] [NAME=value …] program` (#5584).
type EnvAssignmentMode int

const (
	// EnvAssignmentStricter is production: evaluate as written and, for a
	// command that hands env a program, again without env, its assignments
	// written as a prefix (shellparse.EnvAssignmentPrefix); keep that reading
	// only when strictly more restrictive.
	EnvAssignmentStricter EnvAssignmentMode = iota
	// EnvAssignmentOff evaluates as written only, byte for byte pre-#5584.
	EnvAssignmentOff
	// EnvAssignmentOn is the reading without env alone. Diagnostics and tests
	// only: on its own it carries no guarantee of being at least as strict
	// as Off.
	EnvAssignmentOn
)

// EvaluateEnvAssignment is evaluateReadings: it sits between the dry run and
// the word-list reading, beside the reading tree, not nested in it (ADR-044).
//
// # The bypass
//
// `env NAME=value program` sets NAME for the program, as `NAME=value program`
// does. The parser takes env off a command that runs a program, and the
// assignments go with it, so neither the text rules anchored to the start of
// a statement nor the parsed ones saw them: a module path into /tmp, a
// library path into /tmp or a history size of 0 BLOCKed as a prefix and
// decided AUDIT behind env.
//
// The same holds without an assignment: `env sudo program` runs `sudo
// program`, but a text rule anchored on sudo sees env there. So env is
// transparent: a command decides at least what it decides without env.
//
// # The guarantee
//
// The construction of #3991 and #5433: the as-written evaluation is
// untouched, the reading without env is a second evaluation with its own parse and
// argv paths, and it replaces the as-written result only when strictly more
// restrictive (stricterOf). An equal decision keeps the as-written record, and
// on a plain AUDIT tie the reading's other rules follow it, as in every layer
// (withTiedRules, ADR-043): it is the same command without env. Not when only
// the reading shows a builtin's name behind another wrapper (`env -iu HOME nice
// source f`): nice runs a file by that name, so that reading gives no name
// (EvalResult.unearned). Nor when env itself runs a program the shell also has
// as a builtin (`env -i echo '\u200b…'`, `command env echo …`): the text
// without env shows the builtin, which decodes what /bin/echo writes as it
// stands (shellparse.EnvAssignmentReading). The reading is the text a user would type without env
// and is evaluated by the same layers, so it never decides above what that text
// decides on its own.
//
// Carrying the assignments on the parsed segment instead was rejected: the
// text rules would not see them, and a changed segment is read by ALLOW rules
// and `_none` predicates too, so it is not additive (#4289, #4540).
//
// # Cost
//
// A command without the word env in front of another word pays a byte scan;
// one with it pays a parse; only a command that runs a program through env
// pays an evaluation: a plain `env prog args` costs 2 instead of 1. That is one leaf evaluation (ADR-015's construction: the
// ADR-005 budget is spent up front), plus the all-rewrites pass when some
// layer had something to rewrite in the reading, so that one more evasion
// (`env PYTHONPATH=/private/var/tmp/x prog`) does not hide the assignment
// again. A command that BLOCKs as written, or in any reading main has below
// the dry run, pays nothing.
func (e *Engine) EvaluateEnvAssignment(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode EnvAssignmentMode) EvalResult {
	reading, runsBuiltinTwin := "", false
	if mode != EnvAssignmentOff {
		reading, runsBuiltinTwin = shellparse.EnvAssignmentReading(command)
	}
	if reading == "" {
		return e.EvaluateGroupWordList(command, paths, parsed, cwd, GroupWordListStricter)
	}
	prefix := func() EvalResult {
		abandon.Checkpoint()
		n := normalize.NormalizeCommand(reading, cwd)
		prefixPaths := n.Paths
		if paths == nil {
			prefixPaths = nil // the caller withheld them (the accuracy corpus)
		}
		leaf := *e
		leaf.readingsUsed = maxRewritesPerPath
		r := leaf.evaluateReadingTree(reading, prefixPaths, n.Parsed, cwd)
		r.unearned = r.unearned || runsBuiltinTwin
		if wrapped := shellparse.WrappedShellBuiltins(n.Parsed); wrapped > 0 {
			written := parsed
			if written == nil { // the caller handed over the text alone
				written = shellparse.Parse(command, 2)
			}
			r.unearned = r.unearned || wrapped > shellparse.WrappedShellBuiltins(written)
		}
		return r
	}
	if mode == EnvAssignmentOn {
		return prefix()
	}
	return stricterOf(e.EvaluateGroupWordList(command, paths, parsed, cwd, GroupWordListStricter), prefix)
}
