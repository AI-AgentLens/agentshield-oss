package normalize

import (
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// wordValue reads the value a path word resolves to. nil is main's reading:
// the word as written, which expandPath, mountspec and the bare-name readers
// strip with pathnorm.StripShellQuotes. Every function that takes one reads
// the command's structure (which words are flags, text, option values or
// operands) on the words as written, and hands read only the word it is about
// to resolve as a path. The one exception is a container runtime's argv,
// which mountspec.Sources scans for its mount flags in the values.
type wordValue func(string) string

// of is w's value under read.
func (read wordValue) of(w string) string {
	if read == nil {
		return w
	}
	return read(w)
}

// all is every word's value under read: words itself when read is nil.
func (read wordValue) all(words []string) []string {
	if read == nil {
		return words
	}
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = read(w)
	}
	return out
}

// LiteralDollarPaths returns the paths the #5093 reading adds to
// NormalizeCommand(rawCmd, cwd).Paths, or nil when it adds none.
//
// pathnorm.StripShellQuotes returns a word that still holds a `$` or a
// backquote as written, quotes included, so `cat '<home>/Q1$x/../.kube/config'`
// extracted a relative path with quotes in it and never reached
// protected_paths, while bash and zsh read that `$` literally and open the
// file. This reading runs the same extraction with one difference: a word
// whose every `$` and backquote is literal by its quotes resolves to its
// quote-removed value (pathnorm.StripShellQuotesLiteral). A word with a live
// expansion keeps main's reading. Which words are path operands is decided on
// the words as written, exactly as main decides it, with one exception:
// mountspec finds its flags in the values, so a whole-quoted
// `'--volume=<src>:<dst>'` is read as the option docker receives. A value
// that starts with `-` resolves to no path (looksLikePath and the bare-name
// readers refuse it).
//
// It is not part of NormalizeCommand. Its paths are evidence for a second
// evaluation (policy.Engine.EvaluateLiteralDollar), which keeps that
// evaluation's result only when strictly more restrictive. Only the paths main
// does not list are returned.
func LiteralDollarPaths(rawCmd, cwd string) []string {
	if !mayHoldLiteralDollar(rawCmd) {
		return nil
	}
	changed := false
	read := wordValue(func(w string) string {
		v, ok := pathnorm.StripShellQuotesLiteral(w)
		if !ok {
			return w
		}
		changed = true
		return v
	})
	// Each pass parses the command about twice: a checkpoint before each keeps
	// the work a stopped evaluation can still do to the hook budget's unit.
	abandon.Checkpoint()
	args := strings.Fields(rawCmd)
	reading := normalizeReading(args, rawCmd, cwd, read).Paths
	if !changed {
		return nil
	}
	abandon.Checkpoint()
	asWritten := normalize(args, rawCmd, cwd).Paths
	var added []string
	for _, p := range reading {
		if !slices.Contains(asWritten, p) && !slices.Contains(added, p) {
			added = append(added, p)
		}
	}
	return added
}

// mayHoldLiteralDollar is the cheap necessary condition for a literal `$` or
// backquote: one written `\$` or "\`", or one after a single quote (inside
// '...' or $'...'). A command without one has nothing for the reading to read.
func mayHoldLiteralDollar(s string) bool {
	if strings.Contains(s, `\$`) || strings.Contains(s, "\\`") {
		return true
	}
	q := strings.IndexByte(s, '\'')
	return q >= 0 && strings.ContainsAny(s[q+1:], "$`")
}
