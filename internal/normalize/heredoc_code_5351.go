package normalize

import (
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// heredocCodePaths is the second path reading of a command that holds a
// heredoc or here-string marker (#5351). Such a command is not parsed for
// path extraction: fallbackExtract tokenizes it and, from the marker on,
// reads every token as heredoc data until one equals the end word. A
// here-string (`<<<`) has no end word and a heredoc's data starts on the next
// line, so every statement after the marker on its own line was skipped:
// `cat <<< x; cp <a file in ~/.ssh> /tmp/k` yielded no paths at all, and the
// built-in protected-path check had nothing to look at.
//
// This reading walks the statements the shell parser sees, which already
// keeps heredoc data out of the argv: a heredoc body is the redirect's
// document, not words of any statement, and a here-string's word is the
// redirect's word. It reads only:
//
//   - the argv of each top-level segment, with the walk every parsed command
//     gets (extractSegmentPathsAndDomains);
//   - the top-level redirects, minus the data ones (isDataRedirect: the
//     here-string word and the heredoc end word stay out, as on main).
//
// It does not read parsed.Subcommands: a heredoc fed to a shell (`bash <<EOF`)
// is parsed into one, and its body stays out exactly as main keeps it out.
//
// The caller adds these paths to fallbackExtract's, never in place of them,
// so the result is a superset of main's for every input (invariant 2).
//
// A text that does not parse adds nothing. That includes a heredoc whose end
// line never comes (`echo a <<b; cp …` with no line b), which bash runs: it
// reads the rest of the text as the document, then runs the statements after
// the marker. Reading that text here would not be enough, because the
// designated-consumer downgrade (policy.protectedPathConsumerOnly) parses
// the command itself and sees the unparsed text too, so `echo a <<b; ssh -i
// <key> host` would BLOCK where `ssh -i <key> host` records AUDIT. That gap
// is pinned in TestHeredocNoEndLine_AcceptedGap_5351 (internal/policy).
//
// keepDots is the caller's: defaultGlobbing read the same text's tree.
func heredocCodePaths(parsed *shellparse.ParsedCommand, cwd, homeDir string, keepDots bool, read wordValue) []string {
	if parsed == nil || parsed.Fallback {
		return nil
	}
	var paths []string
	for _, seg := range parsed.Segments {
		p, _ := extractSegmentPathsAndDomains(seg, cwd, homeDir, keepDots, read)
		paths = append(paths, p...)
		for _, r := range seg.Redirects {
			if !isDataRedirect(r.Op) {
				paths = append(paths, redirectTargetPaths(r.Op, read.of(r.Path), cwd, homeDir, keepDots)...)
			}
		}
	}
	for _, r := range parsed.Redirects {
		if !isDataRedirect(r.Op) {
			paths = append(paths, redirectTargetPaths(r.Op, read.of(r.Path), cwd, homeDir, keepDots)...)
		}
	}
	return paths
}
