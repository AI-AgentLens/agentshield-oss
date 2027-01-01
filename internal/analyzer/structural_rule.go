package analyzer

import (
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// StructuralRule is the analyzer-side representation of a user-defined structural
// rule from YAML. It mirrors the policy.StructuralMatch fields but lives in the
// analyzer package to avoid import cycles (same pattern as RegexRule).
//
// Evaluated against the ParsedCommand produced by the structural analyzer's
// shell AST parser. This is more robust than regex because:
//   - Flag reordering is handled (rm -rf / == rm --recursive --force /)
//   - Sudo wrapping is transparent (sudo rm -rf / matches "rm" rules)
//   - Pipe chains are first-class (pipe_to, pipe_from)
//   - Glob matching on arguments (args_any: ["/etc/**"])
type StructuralRule struct {
	// Rule metadata (copied from policy.Rule at pipeline build time)
	ID         string
	Decision   string
	Confidence float64
	Reason     string
	Taxonomy   string

	// Command identification
	Executable []string // exact match: "rm" or ["rm", "unlink"]
	SubCommand string   // e.g., "install" for "npm install"

	// Flag predicates
	FlagsAll  []string // must have ALL of these
	FlagsAny  []string // must have at least ONE
	FlagsNone []string // must NOT have any of these

	// Argument predicates (glob patterns)
	ArgsAny  []string // any positional arg matches any glob; on an ALLOW (not negated), EVERY arg must (#4595)
	ArgsNone []string // no positional arg matches any of these

	// Word patterns, set only on a block of an `action:` rule (ActionRule),
	// which never allows and never negates (word_pattern.go).
	ArgsRegex []WordPattern // some operand, or value attached to a long option, matches one
	ArgsAt    []ArgAt       // the operand at each position matches
	// RedirectsTo: an output redirect writes a file that matches one. Of the
	// command the block names, or of any in the text when it names none.
	RedirectsTo []WordPattern

	// wordHome is the home folder those patterns read as `~`. The structural
	// analyzer sets it for one evaluation.
	wordHome *homeSpelling
	// wordDir is the folder a relative path starts from, for a command no `cd`
	// stands before (withDirs). Set as wordHome is.
	wordDir string

	// slashGlobs makes `*` in ArgsAny and ArgsNone stop at '/' on Windows too
	// (globOS). Set on a block of an `action:` rule.
	slashGlobs bool

	// Pipe analysis
	HasPipe         *bool    // command contains a pipe operator
	PipeTo          []string // RHS of pipe is one of these executables
	PipeToFlagsNone []string // don't match if the pipe_to segment has any of these flags
	// PipeToRunsStdin: the pipe_to segment's program is its standard input
	// (`| bash`, not `| bash scripts/x.sh`).
	PipeToRunsStdin bool
	PipeFrom        []string // LHS of pipe is one of these executables, upstream of the pipe_to segment

	// Modifiers
	Negate bool // invert match result
}

// MatchStructuralRule evaluates a single structural rule against a ParsedCommand.
// Returns true if the command matches all specified predicates (AND logic).
// Empty predicates are skipped (vacuously true).
//
// On Windows the rule is evaluated under main's reading of its arguments and
// under Git Bash's (#5049, see quoteReading). A restricting rule fires if
// either evaluation fires; an ALLOW, whose firing takes findings away, only if
// both do. Negation, the every-argument check and args_none's carve-out and
// veto all sit inside one evaluation, so each takes the direction it has in
// this rule. main's evaluation is main's, byte for byte, so the rule never
// decides weaker than it did on main.
func MatchStructuralRule(parsed *ParsedCommand, rule StructuralRule) bool {
	return matchStructuralRuleGated(parsed, rule, readsTwoWays(parsed))
}

// matchStructuralRuleGated is MatchStructuralRule for a command whose
// readsTwoWays is already known: an analyzer computes it once per command.
func matchStructuralRuleGated(parsed *ParsedCommand, rule StructuralRule, twoWays bool) bool {
	twoWays = twoWays || globsHaveBackslash(rule.ArgsAny, rule.ArgsNone)
	return combineReadingsIf(twoWays, restrictingDecision(rule.Decision), func(r quoteReading) bool {
		return matchStructuralRuleAs(parsed, rule, r, nil)
	})
}

// matchStructuralRuleHome is matchStructuralRuleGated with the home folder
// read in its other spellings (#5354). The structural analyzer calls it with
// the evaluation's home folder.
//
// The packs write a path under the home folder as `~/…`. The shell reaches
// the same file through `$HOME/…`, `${HOME}/…` and the folder's absolute
// path, and a tilde pattern matched none of them: on an install that enforces
// by list, `cat $HOME/.ssh/id_rsa` was recorded where `cat ~/.ssh/id_rsa` was
// stopped (0 of 36 respelled rows of the starter list held).
//
// So a rule with a tilde pattern is evaluated a second time. There each tilde
// pattern is compared with the argument's leading home folder written `~`
// (homeSpelling.read). Every other pattern, and every argument that does not
// start with the home folder, reads as written, so the second evaluation
// differs from the first only where a tilde pattern meets one of those
// spellings.
//
// The two are joined as combineReadings joins: a restricting rule fires if
// either fires, an ALLOW only if both do. Negation, an ALLOW's every-argument
// check and args_none's carve-out and veto all sit inside one evaluation. The
// first is main's, byte for byte, so no rule decides weaker than it did.
//
// What it does not read: another account's home folder, a home folder the
// engine does not know written as an absolute path, a variable holding the
// path whose own value starts with $HOME (`K=$HOME/x; cat $K`: the
// materializer binds constants only), and on Windows the MSYS drive form.
func matchStructuralRuleHome(parsed *ParsedCommand, rule StructuralRule, twoWays bool, home *homeSpelling) bool {
	got := matchStructuralRuleGated(parsed, rule, twoWays)
	adds := restrictingDecision(rule.Decision)
	if got == adds || home == nil || !hasTildeGlob(rule.ArgsAny, rule.ArgsNone) {
		// A firing that adds is already "either", and a miss that would have
		// taken a finding away already fails "both".
		return got
	}
	twoWays = twoWays || globsHaveBackslash(rule.ArgsAny, rule.ArgsNone)
	return combineReadingsIf(twoWays, adds, func(r quoteReading) bool {
		return matchStructuralRuleAs(parsed, rule, r, home)
	})
}

// matchStructuralRuleAs is MatchStructuralRule under one reading. home is nil
// for the evaluation as written, and the home folder for the second one
// (matchStructuralRuleHome).
func matchStructuralRuleAs(parsed *ParsedCommand, rule StructuralRule, r quoteReading, home *homeSpelling) bool {
	if parsed == nil {
		return false
	}

	// A redirect no command owns is seen by no segment.
	if matchLooseWrites(parsed, rule, r) {
		return true
	}

	// A structural rule must match at least one segment.
	// We check all segments (including subcommands) for a matching segment.
	segments := allSegments(parsed)
	if len(segments) == 0 {
		return rule.Negate
	}

	matched := false

	// If pipe predicates are specified, check at the pipeline level first.
	if rule.HasPipe != nil || len(rule.PipeTo) > 0 || len(rule.PipeFrom) > 0 {
		if !matchPipePredicates(parsed, rule) {
			return applyNegate(false, rule.Negate)
		}
	}

	// An ALLOW takes findings away from the whole command, so every statement
	// has to earn it (#5166).
	if rule.Decision == "ALLOW" && !rule.Negate {
		for _, seg := range segments {
			if !matchSegment(seg, rule, r, home) {
				return false
			}
		}
		return true
	}

	// Check each segment for command-level predicates.
	for _, seg := range segments {
		if matchSegment(seg, rule, r, home) {
			matched = true
			break
		}
	}

	return applyNegate(matched, rule.Negate)
}

// matchSegment checks if a single CommandSegment satisfies all command-level
// predicates in the rule. All non-empty predicates must match (AND logic).
// If NO predicates are set the rule has no shell-level constraints; return false
// so that under-specified rules (e.g. MCP-only rules loaded into the shell
// pipeline) do not spuriously match every command.
//
// r is the reading the argument globs take (#5049), and home the home folder
// a tilde glob also reads in its other spellings (#5354), nil for as written.
func matchSegment(seg CommandSegment, rule StructuralRule, r quoteReading, home *homeSpelling) bool {
	// Guard: a structural rule with no shell constraints defined should not
	// match any shell command. This prevents MCP-pack rules whose non-shell
	// fields (args_match, tool_name_regex, etc.) are silently dropped by the
	// YAML decoder from becoming catch-all BLOCKs.
	if rule.namesNoCommand() && len(rule.RedirectsTo) == 0 && !rule.Negate {
		return false
	}

	// --- Executable ---
	if len(rule.Executable) > 0 {
		if !stringInList(seg.Executable, rule.Executable) {
			return false
		}
	}

	// --- SubCommand ---
	if rule.SubCommand != "" {
		if !strings.EqualFold(seg.SubCommand, rule.SubCommand) {
			return false
		}
	}

	if rule.slashGlobs { // a block of an `action:` rule
		seg.Flags = optionLetters(seg, r)
	}

	// --- FlagsAll: must have ALL ---
	if len(rule.FlagsAll) > 0 {
		for _, reqFlag := range rule.FlagsAll {
			if !segmentHasFlag(seg, reqFlag) {
				return false
			}
		}
	}

	// --- FlagsAny: must have at least ONE ---
	if len(rule.FlagsAny) > 0 {
		found := false
		for _, anyFlag := range rule.FlagsAny {
			if segmentHasFlag(seg, anyFlag) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// --- FlagsNone: must NOT have any ---
	if len(rule.FlagsNone) > 0 {
		for _, noneFlag := range rule.FlagsNone {
			if segmentHasFlag(seg, noneFlag) {
				return false
			}
		}
	}

	globOS := rule.globOS(runtime.GOOS)

	// --- ArgsAny on an ALLOW: EVERY positional arg matches a glob (#4595) ---
	// An ALLOW vouches for the whole invocation, so its argument predicate
	// must hold for every operand, never for any one. With "at least one",
	// `rm -rf /tmp/x /etc/y` earned ts-allow-rm-tmp from its /tmp operand,
	// and the structural-override tag then dropped the regex BLOCK on the
	// /etc operand. A negated rule keeps the plain reading: inverting "every"
	// would widen the ALLOW instead of narrowing it.
	if len(rule.ArgsAny) > 0 && rule.Decision == "ALLOW" && !rule.Negate {
		if len(seg.Args) == 0 {
			return false
		}
		for _, arg := range seg.Args {
			ok := false
			for _, pattern := range rule.ArgsAny {
				if matchArgGlobHome(arg, pattern, r, home, runtime.GOOS, globOS) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
	}

	// --- ArgsAny: at least one positional arg matches at least one glob ---
	//
	// On a non-ALLOW rule that pairs args_any with args_none, args_none carves
	// OPERANDS out of args_any instead of vetoing the invocation (#4595):
	// `rm -rf /tmp/x /etc/y` has an /etc operand that no exemption covers, so
	// the BLOCK on it must stand. Only ts-struct-block-rm-system has this
	// shape; an ALLOW keeps the invocation-wide veto below.
	operandCarveOut := len(rule.ArgsAny) > 0 && len(rule.ArgsNone) > 0 &&
		rule.Decision != "ALLOW" && !rule.Negate
	if len(rule.ArgsAny) > 0 {
		found := false
		for _, arg := range seg.Args {
			if operandCarveOut && argMatchesAny(arg, rule.ArgsNone, r, home, globOS) {
				continue
			}
			if argMatchesAny(arg, rule.ArgsAny, r, home, globOS) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// --- ArgsNone: no positional arg matches any of these ---
	if len(rule.ArgsNone) > 0 && !operandCarveOut {
		for _, arg := range seg.Args {
			for _, pattern := range rule.ArgsNone {
				if matchArgGlobHome(arg, pattern, r, home, runtime.GOOS, globOS) {
					return false
				}
			}
		}
	}

	return matchArgPatterns(seg, rule, r) && matchWrites(seg.Redirects, seg.Dir, rule, r)
}

// namesNoCommand reports whether rule asks nothing about a command or its
// pipe.
func (rule StructuralRule) namesNoCommand() bool {
	return len(rule.Executable) == 0 &&
		rule.SubCommand == "" &&
		len(rule.FlagsAll) == 0 &&
		len(rule.FlagsAny) == 0 &&
		len(rule.FlagsNone) == 0 &&
		len(rule.ArgsAny) == 0 &&
		len(rule.ArgsNone) == 0 &&
		len(rule.ArgsRegex) == 0 &&
		len(rule.ArgsAt) == 0 &&
		rule.HasPipe == nil &&
		len(rule.PipeTo) == 0 &&
		len(rule.PipeFrom) == 0
}

// matchPipePredicates checks pipeline-level predicates against the full
// ParsedCommand structure (operators, segment order).
func matchPipePredicates(parsed *ParsedCommand, rule StructuralRule) bool {
	hasPipeOp := false
	for _, op := range parsed.Operators {
		if op == "|" {
			hasPipeOp = true
			break
		}
	}

	// --- HasPipe ---
	if rule.HasPipe != nil {
		if *rule.HasPipe != hasPipeOp {
			return false
		}
	}

	if len(rule.PipeTo) == 0 && len(rule.PipeFrom) == 0 {
		return true
	}

	// --- PipeTo: a segment that reads a pipe is one of these executables ---
	// --- PipeFrom: a segment that writes one is one of these ---
	var sinks, sources []int
	for i, op := range parsed.Operators {
		if op != "|" {
			continue
		}
		if i+1 < len(parsed.Segments) && matchPipeSink(parsed, i+1, rule) {
			sinks = append(sinks, i+1)
		}
		if i < len(parsed.Segments) && stringInList(parsed.Segments[i].Executable, rule.PipeFrom) {
			sources = append(sources, i)
		}
	}
	if len(rule.PipeFrom) == 0 {
		return len(sinks) > 0
	}
	if len(rule.PipeTo) == 0 {
		return len(sources) > 0
	}
	// Both: the source's output has to be able to reach the sink (#5494).
	for _, from := range sources {
		if parsed.PipeFeeds(from, sinks) {
			return true
		}
	}
	return false
}

// matchPipeSink checks the segment at i, which reads a pipe, against pipe_to
// and its two conditions.
func matchPipeSink(parsed *ParsedCommand, i int, rule StructuralRule) bool {
	seg := parsed.Segments[i]
	if !stringInList(seg.Executable, rule.PipeTo) {
		return false
	}
	for _, flag := range rule.PipeToFlagsNone {
		if shellFlagIsNotProgram(seg, flag) {
			continue // #4599: errexit / job control, stdin is still the script
		}
		if segmentHasFlag(seg, flag) {
			return false
		}
	}
	return !rule.PipeToRunsStdin || parsed.RunsStdin(i)
}

// segmentHasFlag checks if a segment has a flag by short name, long name,
// or common aliases. This handles the fact that users may write "r" to mean
// both -r and --recursive.
func segmentHasFlag(seg CommandSegment, flag string) bool {
	// Direct lookup in the normalized flags map.
	// The structural parser normalizes: --recursive → "recursive", -r → "r"
	if _, ok := seg.Flags[flag]; ok {
		return true
	}

	// Check common short↔long aliases so users can write either form.
	aliases := flagAliases(flag)
	if (flag == "n" || flag == "dry-run") && isGitCommitSegment(seg) {
		// #4612: for `git commit`, -n is the hook-skipping short flag and
		// --dry-run is its own long option, so the generic n <-> dry-run
		// alias is a misread there.
		aliases = nil
	}
	for _, alias := range aliases {
		if _, ok := seg.Flags[alias]; ok {
			return true
		}
	}

	return false
}

// isGitCommitSegment reports whether seg is a `git commit` invocation.
func isGitCommitSegment(seg CommandSegment) bool {
	return (seg.Executable == "git" || seg.Program == "git") && seg.SubCommand == "commit"
}

// FlagAliases is flagAliases for the policy engine, which reads the long
// names a structural rule's short flags stand for (#5275).
func FlagAliases(flag string) []string { return flagAliases(flag) }

// flagAliases returns known short↔long aliases for common flags.
// This allows rules to use "r" and match "--recursive", or vice versa.
func flagAliases(flag string) []string {
	// Bidirectional alias map: short → long, long → short
	aliasMap := map[string][]string{
		"r":         {"recursive", "R"},
		"R":         {"recursive", "r"},
		"recursive": {"r", "R"},
		"f":         {"force"},
		"force":     {"f"},
		"v":         {"verbose"},
		"verbose":   {"v"},
		"i":         {"interactive"},
		"n":         {"dry-run"},
		"dry-run":   {"n"},
		"o":         {"output"},
		"output":    {"o"},
		"O":         {"output-document"},
		"q":         {"quiet"},
		"quiet":     {"q"},
		"x":         {"extract"},
		// #4606: git (parse-options) and getopt_long accept any unambiguous
		// prefix of a long option. For git the three-letter stem is ambiguous
		// with the verbose negation and is rejected, so the four-letter stem
		// is the shortest spelling that runs as the hook-skipping flag. Only
		// a rule naming that flag reads these.
		"no-verify": {"no-veri", "no-verif"},
	}
	return aliasMap[flag]
}

// matchArgGlob matches a command argument against a glob pattern, for a
// match that adds a finding: on Windows it holds if either reading of the
// argument matches (#5049). A caller whose match can take a finding away
// evaluates under one reading with matchArgGlobAs and joins the evaluations
// itself (combineReadings).
// Supports:
//   - "/"       → exact match
//   - "/etc/**" → prefix match (recursive)
//   - "/dev/sd*" → filepath.Match glob
//   - "*.py"    → suffix match, of a word without a separator
//   - "**/*.py" → the same below any number of directories, none included
func matchArgGlob(arg, pattern string) bool {
	twoWays := wordReadsTwoWays(arg) || globsHaveBackslash([]string{pattern})
	return combineReadingsIf(twoWays, true, func(r quoteReading) bool { return matchArgGlobAs(arg, pattern, r) })
}

// matchArgGlobAs is matchArgGlob under one reading.
func matchArgGlobAs(arg, pattern string, r quoteReading) bool {
	return matchArgGlobOn(arg, pattern, r, runtime.GOOS)
}

// matchArgGlobOn is matchArgGlobAs as goos runs it. Production passes
// runtime.GOOS; the parameter lets the Windows readings be tested on every OS.
//
// Quote removal collapses shell quote-splices in the argument (tar ...
// ~/.ss'h'/, cat /etc/pass'w'd) so an inline quote pair can't dodge an
// args_any / args_none glob the shell itself resolves straight through.
// seg.Args stays raw for every other predicate; only the glob comparison is
// normalized (issue #2813).
//
// Under readMain that is main's quote removal and main's match, byte for byte.
// Under readBash (Windows only) the word keeps the backslash Git Bash keeps
// between two names, and word and pattern are compared in slash form, where
// `*` crosses a separator as Windows filepath.Match always let it cross '/'.
// Keeping the backslash raw instead would stop every `*`-led glob at it
// (Windows filepath.Match stops `*` only at a backslash) and lose `*.pem` on
// every quoted native spelling Git Bash opens.
func matchArgGlobOn(arg, pattern string, r quoteReading, goos string) bool {
	word := r.wordOn(arg, goos)
	if r == readBash && goos == "windows" {
		pattern = toSlash(pattern)
	}
	return matchWordGlob(word, pattern, goos)
}

// matchWordGlob is main's glob match of a word quote removal has already
// read, as goos runs it.
func matchWordGlob(word, pattern, goos string) bool {
	// Same reasoning as the quote-splice collapse, one shell-expansion phase
	// later: a '?'/'*' masking one interior byte of a well-known sensitive path
	// (tar czf k.tgz ~/.?sh/) resolves identically at runtime, so it must not
	// dodge an args_any / args_none glob any more than a quote-splice can
	// (issue #3103).
	return matchDeglobbedWord(shellparse.DeglobPath(word), pattern, goos)
}

// matchDeglobbedWord compares a word DeglobPath has read. A leading "**/"
// stands for any number of directories, none included, as it does in the MCP
// rules (#5059): the rest is tried at the start of the word and after each
// separator.
func matchDeglobbedWord(word, pattern, goos string) bool {
	if rest, ok := strings.CutPrefix(pattern, "**/"); ok {
		for i := 0; i <= len(word); i++ {
			if i == 0 || word[i-1] == '/' || (goos == "windows" && word[i-1] == '\\') {
				if matchDeglobbedWord(word[i:], rest, goos) {
					return true
				}
			}
		}
		// As before the prefix was read: one "*" may still cover part of a name.
	}

	// Handle recursive glob: "/etc/**"
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return word == prefix || strings.HasPrefix(word, prefix+"/")
	}

	// Handle single-level glob: "/etc/*"
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if !strings.HasPrefix(word, prefix+"/") {
			return false
		}
		remainder := strings.TrimPrefix(word, prefix+"/")
		return !strings.Contains(remainder, "/")
	}

	// Standard filepath.Match for wildcards
	if strings.ContainsAny(pattern, "*?[") {
		matched, err := globMatch(pattern, word, goos)
		return err == nil && matched
	}

	// Exact match
	return word == pattern
}

// globOS is the OS whose filepath.Match compares rule's argument globs, on a
// host that runs goos. A structural rule uses the host's own, so on Windows `*`
// crosses '/' and stops at a backslash. An `action:` rule reads its globs the
// same on every host: `*` stops at '/' (ADR-033).
func (rule StructuralRule) globOS(goos string) string {
	if rule.slashGlobs {
		return "linux"
	}
	return goos
}

// globMatch is filepath.Match as goos runs it. A structural rule passes
// runtime.GOOS, so for it this is filepath.Match itself; an action rule passes
// "linux" on Windows too (globOS), and a unit test asks for Windows' reading on
// another OS. Windows takes '\' as the separator and
// never as an escape, and '/' as an ordinary byte, so here '\' becomes this
// OS's '/' and '/' becomes NUL, a byte no argument carries. That is exact
// except inside a character-class range spanning either byte (`[!-0]`).
func globMatch(pattern, name, goos string) (bool, error) {
	if goos == "windows" && runtime.GOOS != "windows" {
		toLocal := strings.NewReplacer("/", "\x00", `\`, "/")
		pattern, name = toLocal.Replace(pattern), toLocal.Replace(name)
	}
	if goos != "windows" {
		return path.Match(pattern, name) // filepath.Match off Windows
	}
	return filepath.Match(pattern, name)
}

// applyNegate inverts the match result if negate is true.
func applyNegate(matched, negate bool) bool {
	if negate {
		return !matched
	}
	return matched
}

// stringInList checks if s is in the list (case-sensitive).
func stringInList(s string, list []string) bool {
	for _, item := range list {
		if s == item {
			return true
		}
	}
	return false
}

func argMatchesAny(arg string, patterns []string, r quoteReading, home *homeSpelling, globOS string) bool {
	for _, pattern := range patterns {
		if matchArgGlobHome(arg, pattern, r, home, runtime.GOOS, globOS) {
			return true
		}
	}
	return false
}
