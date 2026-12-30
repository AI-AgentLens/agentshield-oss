package policy

import (
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// EvaluateCommentEnd is EvaluateDryRun, and for a command with a comment that
// ends in a backslash also the command as a shell reads it, where the next line
// is its own command (shellparse.CommentEndReading, #5638, ADR-061). It is the
// outermost layer, so the dry run and every reading below see that text too.
//
// The reading can only raise: the stricter result is kept, and on a tie the
// as-written record. A command without such a line pays one regex scan.
func (e *Engine) EvaluateCommentEnd(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string) EvalResult {
	asWritten := e.EvaluateDryRun(command, paths, parsed, cwd, e.dryRunMode())
	reading := shellparse.CommentEndReading(command)
	if reading == "" {
		return asWritten
	}
	return withTiedNames(stricterOf(asWritten, func() EvalResult {
		n := normalize.NormalizeCommand(reading, cwd)
		readingPaths := n.Paths
		if paths == nil && normalize.NormalizeCommand(command, cwd).Paths != nil {
			readingPaths = nil // the caller withheld the paths, as in EvaluateLeadingComment
		}
		return e.EvaluateDryRun(reading, readingPaths, n.Parsed, cwd, e.dryRunMode())
	}))
}
