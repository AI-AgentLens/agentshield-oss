package policy

import (
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/guardian"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
	unicheck "github.com/AI-AgentLens/agentshield/internal/unicode"
)

// LeadingCommentMode selects how an evaluation treats comment lines that
// stand above the command (#5339, #5340).
type LeadingCommentMode int

const (
	// LeadingCommentSkip is production (#5340): a command that starts with
	// comment lines and has something below them is evaluated without those
	// lines (shellparse.SplitLeadingCommentLines), and that is the result.
	LeadingCommentSkip LeadingCommentMode = iota
	// LeadingCommentOff evaluates as written only, byte for byte pre-#5339.
	LeadingCommentOff
	// LeadingCommentStricter is #5339's first fix: evaluate below the comment
	// lines and as written, return the stricter decision, and on a tie the
	// record of the reading below. It never decides lower than Off. Kept for
	// tests and as the way back if skipping has to be undone.
	LeadingCommentStricter
)

// EvaluateLeadingComment is EvaluateWithParsedCwd with the #5339/#5340 mode
// explicit.
//
// # The rule
//
// A shell skips the comment lines above a command. So the engine judges a
// command that starts with comment lines as the command below them: the same
// decision and the same record the command gets with nothing above it.
//
// # Why (#5339): a comment line excused the command
//
// The intent label is_bash_comment is true for any text that starts with `#`,
// and for a command of one statement the labels are read on the whole text.
// So one comment line above a single command excused it for every rule that
// lists the label (656 rules, 380 of them BLOCK). A read of the system
// password file decided BLOCK, and the same line under `# note` decided AUDIT
// with no rule named. Measured over every BLOCK rule's own single-line
// true-positive rows (TestLeadingCommentParity): 340 of 1,019 rules decided
// lower under a comment line and 42 more were no longer named.
//
// # Why (#5340): a comment line blocked a harmless command
//
// The other direction. Text rules and the text heuristics read comment text
// as if it were code, so `# never run <an attack>` above two harmless
// commands blocked, and even a comment with nothing in it changed decisions:
// an ALLOW rule anchored at the start of the text no longer applied. Of the
// 7,171 corpus commands, 513 decided higher under a plain `# note` line than
// on their own: 481 went from ALLOW to AUDIT and 32 to BLOCK.
// Gary, 2026-12-11: skip the comment for now, until there is a better answer
// for comments in general.
//
// # What is skipped, and what is not
//
// Only whole LEADING lines that are blank or start with `#`, and only
// lexically (see SplitLeadingCommentLines). At the very start of a command
// nothing is open, so such a line is a comment in sh, bash and
// non-interactive zsh without asking a parser.
//
// A comment further down a command, or at the end of a line, is read as
// before. Telling it from data needs the parser: a `#` line inside an
// unquoted heredoc still runs its substitutions, and a `#` after a
// backslash-newline can be the middle of a word. A comment that only the
// parser sees is what #5342 was.
//
// A command that is nothing but comment lines is evaluated as written, as it
// always was.
//
// Two kinds of comment line are not skipped either, because what they hold
// matters whether or not the line runs. A command under one is read both
// ways and the stricter result kept (LeadingCommentStricter), as before
// #5340:
//
//   - a line with a character the built-in character scan reports (a control
//     character such as ESC, a zero-width or bidi character, a tag character,
//     invalid UTF-8, a carriage return inside a line): it changes what a
//     person sees in a terminal or an approval prompt;
//   - a line with a token or a credential-shaped value, where the engine
//     runs the guardian (guardian-secrets_in_command at BLOCK): the secret
//     is in the agent's command text either way.
//
// # The paths the command is judged on
//
// The reading below the comment lines is normalized on its own, and judged
// on its own argv paths. The paths the caller passed describe the whole
// text, comment included, and a comment can spoil them: a `<<` in it sends
// the normalizer to its heredoc tokenizer, which reads every later line as
// heredoc data and returns no paths at all. Judged on those, a copy of a
// protected file under `# see cat <<EOF` lost its protected-path BLOCK (and
// did so on main before #5340, where the as-written reading had no paths
// either).
//
// One caller passes no paths on purpose: Evaluate(cmd, nil), the accuracy
// corpus, which leaves protected_paths unexercised. It is told apart from a
// caller whose normalizer found none by normalizing the text as written:
// if that yields paths, the caller withheld them, and the reading below gets
// none either. If it yields none, nothing was withheld, and the reading
// below is judged on its own.
//
// # What this gives up
//
// The as-written reading. Before #5340 a rule that matched the comment's own
// text could still block. That only ever stopped a real command where the
// shell does not treat the line as a comment, which is an interactive zsh
// without `interactivecomments`: there `# x; cmd` runs cmd. No supported
// harness is known to hand a multi-line command to such a shell, and for a
// single line the engine never caught it (the whole text is a comment to the
// parser and to the label). It is written down in #5340.
//
// # Cost
//
// One scan of the first line for a command that does not start with `#`.
// A command that does is normalized once more without its comment lines and
// evaluated once: the comment lines cost no second evaluation.
func (e *Engine) EvaluateLeadingComment(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode LeadingCommentMode) EvalResult {
	if mode == LeadingCommentOff {
		return e.EvaluateLiteralDollar(command, paths, parsed, cwd, LiteralDollarStricter)
	}
	lead, body := shellparse.SplitLeadingCommentLines(command)
	if lead == "" || strings.TrimSpace(body) == "" {
		return e.EvaluateLiteralDollar(command, paths, parsed, cwd, LiteralDollarStricter)
	}
	if mode == LeadingCommentSkip && !e.skippable(lead) {
		mode = LeadingCommentStricter
	}
	n := normalize.NormalizeCommand(body, cwd)
	bodyPaths := n.Paths
	if paths == nil && normalize.NormalizeCommand(command, cwd).Paths != nil {
		// The caller withheld the paths (Evaluate(cmd, nil): the accuracy
		// corpus), so the command is judged without them, as it is with no
		// comment above it. Nil paths alone do not say that: see "The paths
		// the command is judged on" above.
		bodyPaths = nil
	}
	below := e.EvaluateLiteralDollar(body, bodyPaths, n.Parsed, cwd, LiteralDollarStricter)
	if mode == LeadingCommentSkip || below.Decision == DecisionBlock || e.readingsAllOn {
		return below
	}
	// LeadingCommentStricter only, from here on.
	asWritten := e.EvaluateLiteralDollar(command, paths, parsed, cwd, LiteralDollarStricter)
	// stricterResult keeps its first argument when that one's decision has no
	// rank. Here the first argument is the reading below, so a policy whose
	// default decision is not one of the four values (a typo such as `DENY`)
	// would let an unranked result replace an as-written BLOCK.
	if preDowngradeRank(below) < 0 {
		return asWritten
	}
	// On a tie the record is the command's own: a rule only the comment lines
	// match is not one the command earned.
	asWritten.unearned = true
	return stricterResult(below, asWritten)
}

// skippable reports whether comment lines hold only text that matters if it
// runs: no character the built-in character scan reports, and no token or
// credential-shaped value. See "What is skipped, and what is not".
func (e *Engine) skippable(lead string) bool {
	// The command follows the comment lines, so a run of carriage returns at
	// their end is inside the text, not at its end, and main reports it.
	// bareCarriageReturn trims the end of what it is given; the extra byte
	// stands for the command.
	if !unicheck.Scan(lead).Clean || bareCarriageReturn(lead+"x") >= 0 {
		return false
	}
	if e.runsGuardian() {
		if f, ok := guardian.InlineSecretsFinding(lead); ok && Decision(f.Decision) == DecisionBlock {
			return false
		}
	}
	return true
}
