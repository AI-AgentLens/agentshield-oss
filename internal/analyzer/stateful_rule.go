package analyzer

import (
	"path"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/seqmatch"
)

// StatefulRule is the analyzer-side representation of a user-defined stateful
// rule from YAML. It matches multi-step attack chains within compound commands
// by checking segment sequences connected by operators.
//
// Inspired by classical control flow analysis, adapted for shell command chains:
//   - Chain steps match against command segments (executable, flags, args)
//   - Operators (&&, ||, ;, |) connect steps and must match
//   - The chain is matched as a subsequence (steps can be non-adjacent)
//
// Example: "curl -o x.sh && chmod +x x.sh && ./x.sh" matches a chain of
// [curl with -o] → [&&] → [chmod] → [&&] → [execution]
type StatefulRule struct {
	// Rule metadata
	ID         string
	Decision   string
	Confidence float64
	Reason     string
	Taxonomy   string

	// Chain pattern
	Chain []ChainStepRule // ordered sequence of steps to match

	// Modifiers
	Negate bool
}

// ChainStepRule is one step in a stateful chain pattern.
type ChainStepRule struct {
	ExecutableAny []string // segment executable is one of these
	FlagsAny      []string // segment has at least one of these flags
	FlagsNone     []string // segment must NOT have any of these flags
	RunsStdin     bool     // the segment is an interpreter whose program is its standard input
	ArgsAny       []string // any positional arg matches glob
	SubcommandAny []string // the segment's subcommand (`push` in `git push`) is one of these

	// RedirectOpsAny: the segment carries a redirect whose operator is one of
	// these, as Redirect.Op spells it ("<<<" is a here-string) (#5210).
	RedirectOpsAny []string
	// StdoutToFile: the segment's standard output ends in a file
	// (stdoutRedirectFile). That file is what a later step's
	// ArgsWrittenFile / ExecutableWrittenFile compares against (#5210).
	StdoutToFile bool
	// ArgsWrittenFile: an operand of the segment is a file written by an
	// earlier segment that matches the nearest earlier StdoutToFile step
	// (writtenFilesBefore). The policy loader refuses it without such a step.
	ArgsWrittenFile bool
	// ExecutableWrittenFile: the segment's command word names such a file by
	// a path (it contains a slash; a bare word is a PATH lookup).
	ExecutableWrittenFile bool

	Operator string // operator connecting to next step: "&&", "||", ";", "|"
}

// hasFileStepPredicate reports whether step uses one of the #5210 predicates
// or SubcommandAny (#5296).
// Each of them constrains a segment, so a step carrying one is a segment step,
// never an operator-only step. The checks that decide that keep their own
// field lists for the older predicates, so no existing rule changes meaning.
func (s ChainStepRule) hasFileStepPredicate() bool {
	return len(s.SubcommandAny) > 0 || len(s.RedirectOpsAny) > 0 || s.StdoutToFile || s.ArgsWrittenFile || s.ExecutableWrittenFile
}

// MatchStatefulRule evaluates a stateful rule against the parsed command's
// segments and operators. The chain is matched as a subsequence — steps can
// be non-adjacent but must appear in order.
//
// On Windows the chain is matched under main's reading of its step arguments
// and under Git Bash's (#5049, see quoteReading), and the two results, after
// negation, are joined by the rule's decision: a restricting rule fires if
// either fires, an ALLOW only if both do. The join is on whole evaluations,
// not on each step, because the subsequence match is greedy and does not
// backtrack: a step that matches one more segment can move where the next
// step is looked for, and lose a chain main matched.
func MatchStatefulRule(parsed *ParsedCommand, rule StatefulRule) bool {
	if parsed == nil || len(parsed.Segments) == 0 || len(rule.Chain) == 0 {
		return applyNegate(false, rule.Negate)
	}

	return matchStatefulRuleGated(parsed, rule, readsTwoWays(parsed))
}

// matchStatefulRuleGated is MatchStatefulRule for a command whose
// readsTwoWays is already known.
func matchStatefulRuleGated(parsed *ParsedCommand, rule StatefulRule, twoWays bool) bool {
	if parsed == nil || len(parsed.Segments) == 0 || len(rule.Chain) == 0 {
		return applyNegate(false, rule.Negate)
	}
	for _, step := range rule.Chain {
		twoWays = twoWays || globsHaveBackslash(step.ArgsAny)
	}
	return combineReadingsIf(twoWays, restrictingDecision(rule.Decision), func(r quoteReading) bool {
		return applyNegate(matchChain(parsed, rule.Chain, r), rule.Negate)
	})
}

// matchChain attempts to match the chain steps against segments and operators
// in order. Each step must match a segment, and operator constraints must
// match the operator between the matched segments. The subsequence skeleton
// (greedy left-to-right, gaps allowed) is the shared seqmatch.Match; the
// operator constraints are enforced by the probe below. r is the reading the
// step argument globs take (#5049).
func matchChain(parsed *ParsedCommand, chain []ChainStepRule, r quoteReading) bool {
	segments := parsed.Segments
	operators := parsed.Operators

	if len(segments) < countSegmentSteps(chain) {
		return false
	}

	probe := func(step ChainStepRule, stepIdx int, seg CommandSegment, segIdx, lastMatchedSegIdx int) seqmatch.Outcome {
		// Operator-only steps constrain the connection, not a segment: the
		// operator after the last matched segment must be the required one
		// (hard failure otherwise), then the same segment is re-checked
		// against the next chain step.
		if step.Operator != "" && len(step.ExecutableAny) == 0 && len(step.FlagsAny) == 0 && len(step.ArgsAny) == 0 && !step.hasFileStepPredicate() {
			if lastMatchedSegIdx >= 0 {
				// Fail closed: if the connecting operator isn't known (index
				// out of range — e.g. the last segment, or a construct the
				// parser doesn't track operators for), don't assume it
				// satisfies the constraint. See #2889.
				if lastMatchedSegIdx >= len(operators) || operators[lastMatchedSegIdx] != step.Operator {
					return seqmatch.Abort // chain broken
				}
			}
			return seqmatch.StepSatisfied
		}

		if !matchChainStep(seg, step, r) || (step.RunsStdin && !parsed.RunsStdin(segIdx)) {
			return seqmatch.Skip
		}

		// A run of a file an earlier step wrote (#5210): the file must be one
		// a segment before this one wrote with its standard output.
		if (step.ArgsWrittenFile || step.ExecutableWrittenFile) &&
			!runsWrittenFile(seg, step, writtenFilesBefore(segments, chain, stepIdx, segIdx, r), r) {
			return seqmatch.Skip
		}

		// Check operator constraint on this step (if it connects to next).
		// Fail closed on unknown operator index — see #2889.
		if step.Operator != "" {
			if segIdx >= len(operators) || operators[segIdx] != step.Operator {
				return seqmatch.Skip // operator doesn't match or is unknown, skip this segment
			}
		}

		// Check operator from previous step. Matched segments can be
		// non-adjacent (e.g. "curl | jq | bash" matches [curl(|), bash] with
		// jq skipped in between), but the connection must be an UNBROKEN run
		// of prevStep.Operator all the way from the previously matched
		// segment to this candidate — not just the single operator
		// immediately after the previous match. Checking only that one index
		// let a chain "leak" across a statement boundary: with curl matched
		// at segIdx 0 and lastMatchedSegIdx pinned at 0, every later
		// candidate re-checked operators[0] (already verified by the
		// step.Operator check above) instead of the operator actually
		// connecting to the candidate — so "curl | grep | sed; python3 file"
		// satisfied a "download piped to interpreter" chain even though the
		// interpreter is a separate statement joined by ";", not "|" (#3277).
		if lastMatchedSegIdx >= 0 && stepIdx > 0 {
			prevStep := chain[stepIdx-1]
			if prevStep.Operator != "" {
				for i := lastMatchedSegIdx; i < segIdx; i++ {
					if i >= len(operators) || operators[i] != prevStep.Operator {
						return seqmatch.Skip // chain broken between prev match and here
					}
				}
			}
		}

		return seqmatch.Matched
	}

	return seqmatch.Match(chain, segments, nil, probe)
}

// matchChainStep checks if a segment matches a single chain step, its
// argument globs under reading r.
func matchChainStep(seg CommandSegment, step ChainStepRule, r quoteReading) bool {
	// --- ExecutableAny ---
	if len(step.ExecutableAny) > 0 {
		if !stringInList(seg.Executable, step.ExecutableAny) {
			return false
		}
	}

	// --- SubcommandAny ---
	if len(step.SubcommandAny) > 0 && !slices.ContainsFunc(step.SubcommandAny, func(want string) bool {
		return strings.EqualFold(seg.SubCommand, want)
	}) {
		return false
	}

	// --- FlagsAny ---
	if len(step.FlagsAny) > 0 {
		found := false
		for _, flag := range step.FlagsAny {
			if segmentHasFlag(seg, flag) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// --- FlagsNone: disqualify if segment has any of these flags ---
	for _, flag := range step.FlagsNone {
		if segmentHasFlag(seg, flag) {
			return false
		}
	}

	// --- ArgsAny ---
	if len(step.ArgsAny) > 0 {
		found := false
		for _, arg := range seg.Args {
			for _, pattern := range step.ArgsAny {
				if matchArgGlobAs(arg, pattern, r) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return false
		}
	}

	// --- RedirectOpsAny (#5210) ---
	if len(step.RedirectOpsAny) > 0 {
		found := false
		for _, rd := range seg.Redirects {
			if stringInList(rd.Op, step.RedirectOpsAny) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// --- StdoutToFile (#5210) ---
	if step.StdoutToFile && stdoutRedirectFile(seg.Redirects) == "" {
		return false
	}

	// At least one predicate must be specified
	if len(step.ExecutableAny) == 0 && len(step.FlagsAny) == 0 && len(step.ArgsAny) == 0 && !step.hasFileStepPredicate() {
		return false
	}

	return true
}

// countSegmentSteps counts chain steps that match segments (not operator-only steps).
func countSegmentSteps(chain []ChainStepRule) int {
	count := 0
	for _, step := range chain {
		if len(step.ExecutableAny) > 0 || len(step.FlagsAny) > 0 || len(step.FlagsNone) > 0 || len(step.ArgsAny) > 0 || step.hasFileStepPredicate() {
			count++
		}
	}
	return count
}

// writtenFilesBefore returns the files that segments before segIdx wrote with
// their standard output, counting only segments that match the nearest
// StdoutToFile step before chain[stepIdx] (#5210). Every such segment counts,
// not only the one the greedy subsequence match bound to that step: in
// `base64 -d > a; base64 -d > b; sh b` the run is of the second write.
//
// Each file is read under r and cleaned (path.Clean), so `./x.sh` and `x.sh`
// name one file. No working-directory model: `cd d && … > x.sh; sh d/x.sh`
// does not match, a miss and never a false match.
func writtenFilesBefore(segments []CommandSegment, chain []ChainStepRule, stepIdx, segIdx int, r quoteReading) []string {
	writer := -1
	for k := stepIdx - 1; k >= 0; k-- {
		if chain[k].StdoutToFile {
			writer = k
			break
		}
	}
	if writer < 0 {
		return nil
	}
	var files []string
	for i := 0; i < segIdx && i < len(segments); i++ {
		if !matchChainStep(segments[i], chain[writer], r) {
			continue
		}
		if f := cleanFileWord(stdoutRedirectFile(segments[i].Redirects), r); f != "" {
			files = append(files, f)
		}
	}
	return files
}

// runsWrittenFile reports whether seg names one of files the way step asks:
// as an operand (ArgsWrittenFile) or as its command word, spelled as a path
// (ExecutableWrittenFile). A step asking for both is satisfied by either.
func runsWrittenFile(seg CommandSegment, step ChainStepRule, files []string, r quoteReading) bool {
	if len(files) == 0 {
		return false
	}
	if step.ArgsWrittenFile {
		for _, a := range seg.Args {
			if stringInList(cleanFileWord(a, r), files) {
				return true
			}
		}
	}
	if step.ExecutableWrittenFile {
		exe := r.word(seg.Executable)
		if strings.Contains(exe, "/") && stringInList(cleanFileWord(exe, r), files) {
			return true
		}
	}
	return false
}

// cleanFileWord is a file word as the shell reads it under r, path-cleaned,
// with macOS's /private alias read short (/private/tmp/x is /tmp/x there);
// "" for an empty word. The alias fold is a file-identity comparison inside
// these chain steps only, so it can only make a write and a run name one
// file; it is not the engine-wide /private reading (#4387), which leaves
// /private/tmp as written.
func cleanFileWord(w string, r quoteReading) string {
	w = r.word(w)
	if w == "" {
		return ""
	}
	w = path.Clean(w)
	for _, a := range [...]string{"/private/tmp", "/private/var", "/private/etc"} {
		if w == a || strings.HasPrefix(w, a+"/") {
			return w[len("/private"):]
		}
	}
	return w
}
