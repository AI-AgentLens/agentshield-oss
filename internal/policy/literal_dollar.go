package policy

import (
	"slices"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// LiteralDollarMode selects how an evaluation treats a path word whose `$` or
// backquote is quoted literally (#5093).
type LiteralDollarMode int

const (
	// LiteralDollarStricter is production: evaluate as written and, when
	// the literal reading names a path the as-written paths lack
	// (normalize.LiteralDollarPaths), again with those paths added; keep the
	// second result only when strictly more restrictive (stricterResult).
	LiteralDollarStricter LiteralDollarMode = iota
	// LiteralDollarOff evaluates as written only, byte for byte pre-#5093.
	LiteralDollarOff
	// LiteralDollarOn is the second evaluation alone, whenever the reading
	// adds a path. Diagnostics and tests only.
	LiteralDollarOn
)

// EvaluateLiteralDollar is EvaluateWithParsedCwd with the #5093 mode
// explicit. It is the outermost reading.
//
// # The bypass
//
// pathnorm.StripShellQuotes returns a word holding a `$` or a backquote as
// written, quotes included, whatever quotes the character sits in. bash and
// zsh read `$` literally inside single quotes and as `\$` inside double
// quotes, so such a word is a static path, but its quotes survived into
// normalize's path list and protected_paths never matched it:
// `cat '<home>/Q1$archive/../.kube/config'` decided ALLOW (ts-allow-readonly)
// where `cat <home>/.kube/config` BLOCKs protected-path, and the shell opens
// the file whenever a directory named `Q1$archive` exists.
//
// # The guarantee
//
// The construction of #3991, #4194, #4289, #4387 and #4540. StripShellQuotes
// is unchanged for every caller. normalize.LiteralDollarPaths reads only the
// value of a word main already reads as a path, and only when every `$` and
// backquote in it is literal. Its paths are added to the as-written paths for
// a second evaluation of the same command text and tree, so the only evidence
// that differs is the path list: the protected-path check and the consumer
// table's count of protected reads see it, and no rule text, flag, name or
// ALLOW reading does. The consumer table's slot test
// (Engine.isProtectedToken) keeps main's reading, so the second evaluation
// cannot credit a slot main did not. (That reading trims a whole-word quote,
// so it already credits `ssh -i '<home>/Q1$x/../.ssh/k' host`: the reading
// decides the consumer's AUDIT there, as for the plain spelling.) Its result
// replaces the as-written one
// only when strictly more restrictive. At an equal decision the as-written
// record, and its attribution, is kept, with the reading's other rules after it
// on a plain AUDIT tie (`cat
// '<home>/Q1$x/../.ssh/id_rsa'` keeps main's sec-block-ssh-private BLOCK
// rather than the reading's protected-path one).
//
// Outermost, so it composes with every other reading by handing them the
// longer path list.
//
// # What it does not reach
//
// A `$` the shell reads literally outside the quote contexts above (a
// trailing `$`, `$` before `/`), a $'...' escape that decodes to `$`, a word
// another reading rewrites (`~<login>`, `/private`, a zsh-only line: each
// normalizes its own text without this reading), and a quoted bare name with
// no `/` (`cat 'id$rsa'` from inside ~/.ssh: the bare-name readers refuse any
// `$`).
//
// # Cost
//
// A command with no `\$`, no "\`" and no `$` or backquote after a single quote
// pays one substring scan: 4,385 of 5,752 recorded real commands. Any other
// pays one extra normalize, a second one when a word was read, and the second
// evaluation only when an added path can change a decision
// (argvPathsCanChange): never, on those recorded commands.
//
// The as-written evaluation runs first, and a BLOCK that stands ends the call
// there, before the reading does any work: nothing is stricter than a BLOCK,
// so stricterResult would return that result anyway. A command main BLOCKs
// therefore costs what it costs on main. The first version read and evaluated
// the reading before it looked at the as-written result, about twice main's
// work on such a command. The hook answers the fail-safe AUDIT when its
// budget runs out, so that extra work turned main's BLOCK of a 1.3 MB command
// into AUDIT inside Codex's 10 s hook timeout (review pass 1, measured).
//
// One case still pays both evaluations: audit-only mode, when the as-written
// result is a BLOCK the mode lowered and the reading adds a protected path.
// That result is not final, because the reading can find a path the
// self-protection keep holds. A command built for it (69 KB, Codex's hook
// timeout) ran out of budget there and its record was the fail-safe AUDIT,
// where main's named protected-path; the decision was AUDIT on both (review
// pass 2). TestLiteralDollar_AuditOnlyLoweredBlockStillReadsTheReading_PinnedCost_5093
// pins it.
func (e *Engine) EvaluateLiteralDollar(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode LiteralDollarMode) EvalResult {
	result, _ := e.evaluateLiteralDollar(command, paths, parsed, cwd, mode)
	return result
}

// literalDollarWork is what one EvaluateLiteralDollar call did. The tests
// that pin its cost read it; nothing else does.
type literalDollarWork struct {
	evaluations int  // engine evaluations run: 1 or 2
	read        bool // normalize.LiteralDollarPaths ran
}

func (e *Engine) evaluateLiteralDollar(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode LiteralDollarMode) (EvalResult, literalDollarWork) {
	var work literalDollarWork
	if e.readingsAllOn && mode == LiteralDollarStricter {
		mode = LiteralDollarOn
	}
	eval := func(p []string) EvalResult {
		work.evaluations++
		return e.EvaluateZshReading(command, p, parsed, cwd, ZshReadingStricter)
	}
	// A caller that supplied no paths (Evaluate(cmd, nil): the accuracy
	// corpus) gets none for the reading either, so both evaluations are
	// judged on the same evidence.
	if mode == LiteralDollarOff || paths == nil {
		return eval(paths), work
	}
	var asWritten EvalResult
	if mode == LiteralDollarStricter {
		asWritten = eval(paths)
		// A BLOCK with no OriginalDecision is one that stands: enforce mode's,
		// or one the self-protection keep held in audit-only mode. A BLOCK
		// that audit-only lowered arrives as AUDIT and goes on to the reading,
		// which can still find a path the keep holds.
		if asWritten.Decision == DecisionBlock && asWritten.OriginalDecision == "" {
			return asWritten, work
		}
	}
	work.read = true
	added := normalize.LiteralDollarPaths(command, cwd)
	readingPaths := paths
	if e.argvPathsCanChange(added, cwd) {
		readingPaths = slices.Clone(paths)
		for _, p := range added {
			if !slices.Contains(readingPaths, p) {
				readingPaths = append(readingPaths, p)
			}
		}
	}
	if len(readingPaths) == len(paths) {
		if mode == LiteralDollarOn {
			return eval(paths), work
		}
		return asWritten, work
	}
	if mode == LiteralDollarOn {
		return eval(readingPaths), work
	}
	r := e.withReading(asWritten, func(child *Engine) EvalResult {
		work.evaluations++
		return child.EvaluateZshReading(command, readingPaths, parsed, cwd, ZshReadingStricter)
	})
	return r, work
}

// argvPathsCanChange reports whether adding these argv paths can change an
// evaluation. Outside the opt-in artifact-hash stage, which reads every argv
// path, the engine reads argv paths only through protectedPathMatches: the
// protected-path check, the consumer table's count of protected reads and the
// self-protection keep. So a path can change a decision only if a
// protected_paths pattern matches it under one of the readings the inner
// layers apply to paths: as written or with the macOS /private alias written
// short (EvaluatePrivateAlias, which shortens cwd too), case-folded or not
// (EvaluateCaseFold). Any other added path decides exactly as main, and its
// second evaluation would only cost time: on the recorded real commands the
// reading added a path to 207 of 5,752, none of them protected. The hook
// answers AUDIT when its time budget runs out, so that cost is not free.
func (e *Engine) argvPathsCanChange(added []string, cwd string) bool {
	if len(added) == 0 {
		return false
	}
	if e.registry != nil {
		for _, a := range e.registry.Analyzers() {
			if a.Name() == "artifact-hash" {
				return true
			}
		}
	}
	cwds := []string{cwd}
	if short := pathnorm.CanonicalPrivateAlias(cwd); short != "" {
		cwds = append(cwds, short)
	}
	for _, p := range added {
		spellings := []string{p}
		if short := pathnorm.CanonicalPrivateAlias(p); short != "" {
			spellings = append(spellings, short)
		}
		for _, s := range spellings {
			for _, d := range cwds {
				for _, fold := range []bool{false, true} {
					if hit, _ := e.checkProtectedPaths([]string{s}, d, fold); hit {
						return true
					}
				}
			}
		}
	}
	return false
}
