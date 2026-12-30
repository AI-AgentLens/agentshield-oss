package policy

import (
	"fmt"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The protected-path check for the text a local shell carrier runs (#5258).
//
// The checks in evaluateFrom read the path words normalize takes from the
// command, and normalize treats the body of `bash -c '...'` and `eval '...'`
// as inert text. That is deliberate, and it stays (agentshield-oss#9): the
// body of `docker run --rm img bash -c '... path=/home/user/.ssh/id_rsa'`
// names a path inside a container, and blocking the docker call was a false
// BLOCK. But it also meant `bash -c "cat ~/acme-secrets/x"` decided AUDIT with
// no rule while `cat ~/acme-secrets/x` BLOCKs: an agent that wraps a read gets
// past a customer's protected path.
//
// What tells the two apart is where the body runs, and the parse already
// knows. A segment whose own executable is a shell given `-c`, or `eval`, runs
// its body on this machine, as this user, from this directory. Exec wrappers
// (`sudo`, `env`, `nohup`, ...) are already peeled off the segment's
// executable, exactly as the top-level check sees through them. A body handed
// to another machine or a container is an argument of a segment whose
// executable is `docker`, `ssh` or `kubectl`: not a shell, so not read here,
// and oss#9 stays fixed. The list is closed on purpose: shellparse's
// IsShellInterpreter spellings with their own `-c`, and a bare `eval`.
//
// The body gets what the same text gets at the top level, no more, in the two
// readings the top level has:
//
//   - carrierBodyProtectedRead: normalize's path words for the body, as
//     `protected-path`;
//   - carrierBodyMaterializedRead: the paths the substitution analyzer builds
//     from the body's variables (`bash -c "cat $HOME/acme-secrets/x"`), as
//     `protected-path-via-substitution`. Like the top-level post-pass, only
//     with the analyzer pipeline.
//
// Unlike the top-level check, neither returns before the rules run. Both are
// asked after the pipeline (or the regex-only fallback) has decided, and only
// of a command that decision did not BLOCK (raiseForCarrierBody). A wrapped
// read that a rule already BLOCKs therefore keeps the record it has on main,
// rule ids and taxonomy, and a new BLOCK adds its rule to whatever the
// pipeline recorded.
//
// Both ask the designated-consumer carve-out of the body: `bash -c 'ssh -i
// ~/.ssh/k host'` is not a BLOCK, as `ssh -i ~/.ssh/k host` is not. Text
// inside the body stays text: `bash -c 'echo "see ~/acme-secrets/x"'` and a
// grep pattern are decided by the same argument classes as at the top level.
//
// It only adds a BLOCK, to a result that was not one.
//
// Not read here, each decided as before this change (pinned in the test file):
//   - a trap's body: the dry run reads it (#5547);
//   - a shell's heredoc or here-string body, `source <(...)`,
//     `su -c`, and the carriers that take source as a positional word
//     (`xargs sh -c`, `find -exec sh -c`, `watch`): other carriers, not on
//     the closed list;
//   - arguments after the body (`bash -c 'cat "$1"' _ <path>`), a shell
//     whose options continue after `-c` (`bash -c -x '...'`), and eval behind
//     a shell word that does run a builtin (`command eval '...'`);
//   - a path the body reaches through a wildcard: the top-level gap #4762,
//     which the body inherits rather than widens;
//   - a carrier nested with escaped double quotes (`bash -c "sh -c \"...\""`):
//     shellparse's payload reading keeps the backslashes inside double
//     quotes, so the inner body is not the text the inner shell runs. That
//     reading is shared by every carrier surface and is not changed here
//     (#4412);
//   - a managed host's own directory (ManagedConfigProtectedPath): see
//     carrierBodyEngine.

// carrierBodyDepth bounds how many local carriers deep the check reads:
// `bash -c "eval 'sh -c ...'"` is three. A read nested deeper is not seen.
const carrierBodyDepth = 3

// localCarrierBody returns the shell source seg runs on this machine, or ""
// when seg is not a local shell carrier or carries no source.
//
// eval is a carrier only as the command word itself. Behind an exec wrapper
// it is not the builtin: `sudo eval '...'` and `env eval '...'` ask for a
// program named eval and run nothing (the call #4925 made for the
// substitution analyzer's carrier arm).
//
// A shell is a carrier only when the `-c` is its own: among its options,
// before its first operand, with the parser's captured payload being that
// operand. `bash ./run.sh -c '...'` hands `-c` and the text to the script, and
// the parser's CFlagArg (the word after any c-bearing cluster, wherever it
// sits) cannot tell the two apart.
func localCarrierBody(seg analyzer.CommandSegment) string {
	switch {
	case seg.Executable == "eval" && !seg.Wrapped:
	case seg.IsShell && seg.CFlagArg != "" && shellDashCPayload(seg.RawWords) == seg.CFlagArg:
	default:
		return ""
	}
	return shellparse.ExtractInlineCode(seg)
}

// shellDashCPayload returns the word a shell invoked with words runs as its
// `-c` program: its first operand, when a `-c` is among the options before
// it. "" when there is no such option or the first operand comes first.
//
// Options are read as bash, zsh, dash and ksh read them: a `-` or `+` cluster
// of single letters, where each `o` or `O` takes the next word as its value
// (`-eo pipefail`, `-O extglob`), and long options, of which `--rcfile` and
// `--init-file` take one. `--` or a lone `-` ends them. A spelling this does
// not model reads as "not a carrier", which is the decision before #5258.
func shellDashCPayload(words []string) string {
	sawC := false
	for i := 0; i < len(words); i++ {
		w := pathnorm.StripShellQuotes(words[i])
		switch {
		case w == "--" || w == "-":
			if sawC && i+1 < len(words) {
				return words[i+1]
			}
			return ""
		case strings.HasPrefix(w, "--"):
			if w == "--rcfile" || w == "--init-file" {
				i++
			}
		case len(w) > 1 && (w[0] == '-' || w[0] == '+'):
			cluster := w[1:]
			if w[0] == '-' && strings.ContainsRune(cluster, 'c') {
				sawC = true
			}
			i += strings.Count(cluster, "o") + strings.Count(cluster, "O")
		default:
			if sawC {
				return words[i]
			}
			return ""
		}
	}
	return ""
}

// carrierBodyEngine is the engine a carrier body's paths are checked with: e
// without the managed host's own directory among its protected paths.
//
// A protected-path BLOCK on that directory joins the audit-only keep set by
// construction (mcp.ShellSelfProtectionKeep keeps a BLOCK whose matched path
// is AgentShield's configuration). Reading wrapped bodies for it would change
// what audit-only mode blocks on a managed host, which is a self-protection
// change with its own review and decision (#5261). So for that one pattern a
// wrapped command decides as before this change. When the pattern is not in
// the list, which is every host that is not managed, this is e itself.
//
// The dry-run reading layer judges every text it recovers with this engine
// too (EvaluateDryRun), so this stays the one place the carve-out lives.
func (e *Engine) carrierBodyEngine() *Engine {
	return e.WithoutProtectedPath(ManagedConfigProtectedPath)
}

// matchedOnly returns the paths a protected_paths pattern of e matches. The
// record and the audit-only keep are given these, not the body's whole path
// list, so neither names a path this check left out.
func (e *Engine) matchedOnly(paths []string, cwd string, foldCase bool) []string {
	var out []string
	for _, p := range paths {
		if hit, _ := e.checkProtectedPaths([]string{p}, cwd, foldCase); hit {
			out = append(out, p)
		}
	}
	return out
}

// eachLocalCarrierBody calls visit with the body of every local shell carrier
// reachable from parsed, outermost first, and stops at the first visit that
// returns true. bodyParsed is the body's own parse.
//
// resolve is #3991's program-name reading: a shell named by its path
// (`/bin/bash -c ...`) is read as the shell it runs, through
// shellparse.ProgramView. That view is restrict-only and so is every visitor
// here. Off, a path-spelled shell is not a carrier, as before #3991.
func eachLocalCarrierBody(parsed *analyzer.ParsedCommand, resolve bool, depth int, visit func(body string, bodyParsed *analyzer.ParsedCommand) bool) bool {
	if parsed == nil || depth <= 0 {
		return false
	}
	views := []*analyzer.ParsedCommand{parsed}
	if resolve {
		if view := shellparse.ProgramView(parsed); view != nil {
			views = append(views, view)
		}
	}
	seen := map[string]bool{}
	for _, view := range views {
		// A substitution body always runs (#4030), so a carrier inside
		// `$(...)` is a carrier too. Substitutions lists every one, at any
		// nesting depth.
		segs := view.Segments
		for _, s := range view.Substitutions {
			if s.Parsed != nil {
				segs = append(segs[:len(segs):len(segs)], s.Parsed.Segments...)
			}
		}
		for _, seg := range segs {
			body := localCarrierBody(seg)
			if body == "" || seen[body] {
				continue
			}
			seen[body] = true
			bodyParsed := shellparse.Parse(body, 2)
			if visit(body, bodyParsed) || eachLocalCarrierBody(bodyParsed, resolve, depth-1, visit) {
				return true
			}
		}
	}
	return false
}

// carrierBodyProtectedRead reports a protected path that the body of a local
// shell carrier in parsed names, outside a designated consumer's slot. on is
// the body's paths the match was made on and rule the pattern, for the record.
func (e *Engine) carrierBodyProtectedRead(parsed *analyzer.ParsedCommand, cwd string, resolve, foldCase bool) (on []string, rule string, ok bool) {
	b := e.carrierBodyEngine()
	ok = eachLocalCarrierBody(parsed, resolve, carrierBodyDepth, func(body string, bodyParsed *analyzer.ParsedCommand) bool {
		paths := normalize.NormalizeCommand(body, cwd).Paths
		blocked, pattern := b.checkProtectedPaths(paths, cwd, foldCase)
		if !blocked {
			return false
		}
		if only, _ := b.protectedPathConsumerOnly(body, bodyParsed, paths, cwd, foldCase); only {
			return false
		}
		// As at the top level (#5021 P-c): the record names a read the
		// body's consumer slots do not account for.
		on, rule = paths, pattern
		if besides := b.slotFreePaths(body, cwd, foldCase); besides != nil {
			if hit, r := b.checkProtectedPaths(besides, cwd, foldCase); hit {
				on, rule = besides, r
			}
		}
		on = b.matchedOnly(on, cwd, foldCase)
		return true
	})
	return on, rule, ok
}

// carrierBodyMaterializedRead is carrierBodyProtectedRead for the paths the
// substitution analyzer builds from the body's variables, the body's share of
// the post-pass on ctx.MaterializedPaths. Nothing without the pipeline.
func (e *Engine) carrierBodyMaterializedRead(parsed *analyzer.ParsedCommand, cwd string, resolve, foldCase bool) (on []string, rule string, ok bool) {
	if e.registry == nil {
		return nil, "", false
	}
	b := e.carrierBodyEngine()
	ok = eachLocalCarrierBody(parsed, resolve, carrierBodyDepth, func(body string, bodyParsed *analyzer.ParsedCommand) bool {
		built := b.materializedPaths(body, cwd)
		blocked, pattern := b.checkProtectedPaths(built, cwd, foldCase)
		if !blocked {
			return false
		}
		// A consumer-only body still BLOCKs on a path built from its text
		// with the slots taken out, as the top-level post-pass does.
		paths := normalize.NormalizeCommand(body, cwd).Paths
		if only, _ := b.protectedPathConsumerOnly(body, bodyParsed, paths, cwd, foldCase); only {
			built = b.slotFreeMaterialized(body, cwd, foldCase)
			if blocked, pattern = b.checkProtectedPaths(built, cwd, foldCase); !blocked {
				return false
			}
		}
		on, rule = b.matchedOnly(built, cwd, foldCase), pattern
		return true
	})
	return on, rule, ok
}

// raiseForCarrierBody BLOCKs result when it is not a BLOCK already and the
// body of a local shell carrier in the command reads a protected path, with
// the rule id, reason and taxonomy the top-level checks record. on is the
// path list the match was made on, for the audit-only keep.
//
// A command with a carrier never reads as "every operand named" to
// sshReceiptHits, so an ssh pattern attests the key read (nil parse).
//
// parsed may be nil, as it is when normalize skipped the parse (a heredoc in
// the command); the command is then parsed here, once.
func (e *Engine) raiseForCarrierBody(result *EvalResult, command string, parsed *analyzer.ParsedCommand, cwd string, resolve, foldCase bool) (on []string, raised bool) {
	if result.Decision == DecisionBlock || len(e.policy.Defaults.ProtectedPaths) == 0 {
		return nil, false
	}
	if parsed == nil {
		parsed = shellparse.Parse(command, 2)
	}
	id, reason := ProtectedPathRuleID, "Access to protected path denied: %s"
	on, rule, ok := e.carrierBodyProtectedRead(parsed, cwd, resolve, foldCase)
	if !ok {
		id, reason = "protected-path-via-substitution", "Access to protected path denied (resolved via variable substitution): %s"
		if on, rule, ok = e.carrierBodyMaterializedRead(parsed, cwd, resolve, foldCase); !ok {
			return nil, false
		}
	}
	// Asked only below BLOCK, so the rules on the record only recorded: this
	// id alone decides (#5302), and leads the record (#5304, finish's
	// leadWithDeciders).
	blockDecidedBy(result, false, id)
	hits := e.sshReceiptHits(nil, e.protectedPathHits(on, rule, cwd, true), cwd)
	noteNode(result, id, protectedPathRefFor(rule, hits))
	result.Decision = DecisionBlock
	result.TriggeredRules = append(result.TriggeredRules, id)
	result.Reasons = append(result.Reasons, fmt.Sprintf(reason, rule))
	result.TaxonomyRefs = addProtectedPathTaxonomy(result.TaxonomyRefs, rule, hits)
	return on, true
}
