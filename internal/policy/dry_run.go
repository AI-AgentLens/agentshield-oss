package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/dryrun"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// DryRunMode selects whether an evaluation also judges the texts a dry run of
// the command proves would reach a program that runs them (#3798).
type DryRunMode int

const (
	// DryRunStricter is production: evaluate as written and, unless that
	// already BLOCKs, interpret the command with nothing running
	// (internal/dryrun) and evaluate each text it recovers; keep a recovered
	// reading only when strictly more restrictive (stricterResult).
	DryRunStricter DryRunMode = iota
	// DryRunOff evaluates as written only, byte for byte pre-#3798.
	// `analyzer: {dry_run: false}` in agentshield.yaml selects it
	// (config.AnalyzerConfig.DryRun, assembly.DryRun, Engine.SetDryRun).
	DryRunOff
)

// SetDryRun turns the dry-run reading on (the default) or off for every
// evaluation through EvaluateWithParsedCwd.
func (e *Engine) SetDryRun(on bool) {
	e.dryRunOff = !on
}

func (e *Engine) dryRunMode() DryRunMode {
	if e.dryRunOff {
		return DryRunOff
	}
	return DryRunStricter
}

// EvaluateDryRun is EvaluateWithParsedCwd with the #3798 mode explicit. It is
// the outermost reading layer: every other one sits below it, in
// EvaluateLeadingComment.
//
// # The gap
//
// Every other layer reads the command's text. A text the command computes
// and then hands to a shell is not in it: `echo '<payload>' | $SHELL`,
// `| ${SHELL:-bash}`, `| $0`, `| $(echo bash)`, `| builtin . /dev/stdin`,
// `| eval . /dev/stdin`, `| { read -r c; $c; }`. The payload is data to an
// echo, so it decided AUDIT where `| bash` BLOCKs (#3798's gap rows; pinned
// at the predicate by internal/shellparse/indirect_executor_gap_test.go,
// which this layer leaves unchanged).
//
// # What it reads
//
// internal/dryrun interprets the command with every side effect stubbed:
// nothing executes and nothing on disk changes. It returns three kinds of
// text, and only these:
//
//   - text proven to reach a shell parser: a shell's stdin or -c argument
//     (bash, sh, zsh, dash, ksh and their versioned and restricted
//     spellings, behind exec wrappers), eval's arguments, and what
//     `source /dev/stdin` reads;
//   - a command whose name was computed at run time ($c, ${a[0]}, $(…)),
//     written back as a command line;
//   - the argument a program hands to a shell, as the engine's carrier
//     readers know those programs (shellparse.ShellSourceArgValue:
//     osascript's `do shell script` and the rest of its table), so a
//     carrier the as-written regex-only path cannot read decides as its
//     `bash -c` twin.
//
// zsh's command-word spellings (noglob, nocorrect, -, repeat N, =name) are
// read through, as the engine reads them (#4597).
//
// It never re-judges a literally named command from its expanded arguments.
// The spike tried that and it put 35 true negatives at BLOCK: rules read
// quoting, and `sed 's/dropdb/X/'` written back as `sed s/dropdb/X/` has lost
// the context that the word is data.
//
// # The guarantee
//
// The construction of #3991 and every layer since. The as-written
// evaluation (EvaluateLeadingComment, the whole chain below) is untouched.
// Each recovered text is a second, independent evaluation through that same
// chain, normalized the way the hook normalizes a command, and it replaces
// the result only when strictly more restrictive (stricterResult, so in
// audit-only mode its tie rule, keptOnTie, applies too) and a rule decided
// it: a recovered reading that only reached the policy's default decision
// is not evidence, and under a REQUIRE_APPROVAL default it would prompt for
// an allowed command naming no rule. No tie rule of its
// own: at an equal decision the as-written record is kept. The layer below
// never calls this one, so a recovered text is not dry-run again.
//
// Everything the dry run cannot finish (a parse error, a refused construct,
// a bound hit, a panic) returns the as-written result.
//
// # The record
//
// A recovered reading that wins is the payload's own evaluation, so the
// record names the payload's own rules and taxonomy, as if the agent had
// typed it. It carries a dry_run note (analyzer.NoteDryRun) saying how the
// text reached its program, never the text: notes reach the audit event.
//
// # Cost
//
// A command that BLOCKs as written pays nothing. Any other pays one dry run
// (bounded by dryrun.MaxSteps, dryrun.MaxWork and the rest of internal/
// dryrun's budgets, with dryrun.Backstop as the wall-clock backstop) and one
// evaluation per recovered text (at most dryrun.MaxTexts, each at most
// dryrun.MaxTextBytes, and together at most maxDryRunTextBytes), stopping at
// the first BLOCK.
func (e *Engine) EvaluateDryRun(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode DryRunMode) EvalResult {
	asWritten := e.evaluateReadings(command, paths, parsed, cwd)
	// Nothing outranks a BLOCK, and stricterResult keeps an unranked result
	// (a policy default outside the four decisions) whatever the other is.
	if mode == DryRunOff || asWritten.Decision == DecisionBlock || preDowngradeRank(asWritten) < 0 {
		return asWritten
	}
	return e.dryRunReadings(command, paths, cwd, asWritten)
}

// dryRunAmplifiedSentinel is the text the dry run evaluates when a command
// makes it build far more shell input than the command holds (ADR-006,
// #5410). No shell ever runs it. It exists so that a pack rule
// (ts-block-dry-run-amplified-shell-input) decides what amplification means:
// its decision, its taxonomy, and its off switch, like any rule. It names
// nothing another rule matches (TestDryRunAmplification_SentinelMatchesOnlyItsRule).
const dryRunAmplifiedSentinel = "__dry_run_amplified_shell_input__"

// dryRunAmplificationFloor and dryRunAmplificationRatio define amplification:
// the texts a dry run recovered total more than both 4 KB and 8 times the
// command's own length. Measured on 27,355 real shell rows (ADR-006),
// legitimate commands recover at most 3,906 bytes, at most 6.05 times their
// length; a doubled variable or a brace loop piped to a shell reach 30 to 212
// times. The bound is on the total, so splitting the output over the dry
// run's eight texts does not hide it.
const (
	dryRunAmplificationFloor = 4 << 10
	dryRunAmplificationRatio = 8
)

// dryRunAmplified reports the total bytes of the recovered texts, and whether
// they amplify the command past both bounds.
func dryRunAmplified(command string, texts []dryrun.Text) (int, bool) {
	total := 0
	for _, t := range texts {
		total += len(t.Text)
	}
	return total, total > dryRunAmplificationFloor && total > dryRunAmplificationRatio*len(command)
}

// dryRunFor is the dry run, a variable so tests can make it misbehave.
var dryRunFor = dryrun.Run

// dryRunScript is the dry run the layer runs for command, and the script it
// ran: the command, or, when bash does not parse it, the engine's zsh
// reading of it (shellparse.ZshReading, #4598), the same command in a
// spelling bash parses (`: ${(U)HOME}; C`, `{ C }`, `() { C }`). Without
// that the bash-valid twin of a command could raise where the zsh spelling
// the Mac's shell runs could not (TestZshReadingParity).
func dryRunScript(command, cwd string) (dryrun.Result, string) {
	found := dryRunFor(command, cwd)
	if found.Stop == "parse error" {
		if zr := shellparse.ZshReading(command); zr != "" {
			return dryRunFor(zr, cwd), zr
		}
	}
	return found, command
}

// maxDryRunTextBytes bounds the recovered text one command's dry run may
// have evaluated, all texts together: each is a full evaluation, and the
// hook has a decision budget (#4772).
const maxDryRunTextBytes = 64 << 10

// dryRunReadings is the dry run and its recovered readings, after the
// as-written evaluation. Any panic on the way returns asWritten.
func (e *Engine) dryRunReadings(command string, paths []string, cwd string, asWritten EvalResult) (result EvalResult) {
	result = asWritten
	defer func() {
		if recover() != nil {
			result = asWritten
		}
	}()
	// No checkpoint here: the dry run is bounded on its own (its budgets),
	// and one here would stand at the end of the as-written evaluation,
	// where main has none (the watchdog's unit test measures between them).
	found, script := dryRunScript(command, cwd)
	if len(found.Texts) == 0 {
		return asWritten
	}
	// ADR-006 (#5410): a command that makes the dry run build far more shell
	// input than it holds is put to the amplification rule before any text is
	// read. Reading them all is how a 154-byte brace loop spent 20 s of
	// analysis and got the hook budget's AUDIT. Only a rule decides it (with
	// no rule the sentinel reaches the policy default, which is not
	// evidence), and only a BLOCK that stands ends the call here. Anything
	// else (the rule switched off, or lowered in audit-only mode) goes on to
	// read every text as before, so this can only raise a decision.
	if total, amplified := dryRunAmplified(command, found.Texts); amplified {
		if r := e.evaluate(dryRunAmplifiedSentinel, nil, nil, cwd, false, false); len(r.TriggeredRules) > 0 {
			r.Notes = analyzer.AppendNote(slices.Clip(r.Notes), analyzer.Note{
				Kind:   analyzer.NoteDryRun,
				Rule:   r.TriggeredRules[0],
				Detail: fmt.Sprintf("the command builds %d bytes of shell input from %d", total, len(command)),
			})
			result = stricterResult(result, r)
			if result.Decision == DecisionBlock && result.OriginalDecision == "" {
				return result
			}
		}
	}
	// A caller that withheld the paths (Evaluate(cmd, nil): the accuracy
	// corpus) has every recovered text judged without them too, as
	// EvaluateLeadingComment does: nil paths alone do not say that, since
	// the hook's paths for a heredoc are nil.
	withheld := paths == nil && normalize.NormalizeCommand(command, cwd).Paths != nil
	budget := maxDryRunTextBytes
	// A recovered text is a wrapped command's body, so it is judged as a
	// carrier body is: the managed host's own directory decides as on main
	// (carrierBodyEngine, #5261). Text rules still read it.
	//
	// And it is never lowered for a trusted download source (#4317). That
	// lowering holds for a command that, as written, is nothing but a plain
	// download and its interpreter. A recovered text is read without the
	// command that produced it (a proxy exported in front, a changed PATH),
	// so its download-and-run finding keeps its decision.
	body := e.carrierBodyEngine().withoutTrustedSource()
	for _, t := range found.Texts {
		abandon.Checkpoint()
		if strings.TrimSpace(t.Text) == strings.TrimSpace(command) || strings.TrimSpace(t.Text) == strings.TrimSpace(script) {
			continue
		}
		if budget -= len(t.Text); budget < 0 {
			break
		}
		// A recovered text past the chain bound is not parsed (#4778): it is
		// skipped, not turned into the whole call's chain_too_long decision.
		if shellparse.ChainOperators(t.Text) > shellparse.MaxChainOperators {
			continue
		}
		n := normalize.NormalizeCommand(t.Text, cwd)
		textPaths := n.Paths
		if withheld {
			textPaths = nil
		}
		r := body.evaluateReadings(t.Text, textPaths, n.Parsed, cwd)
		// A reading no rule decided is the policy's default decision, which is
		// not evidence about the text: under the REQUIRE_APPROVAL default of
		// configs/default_policy.yaml it would turn an allowed command into a
		// prompt naming no rule (only deny what you can justify).
		if len(r.TriggeredRules) == 0 {
			continue
		}
		picked := stricterResult(result, r)
		if picked.Decision != result.Decision || preDowngradeRank(picked) != preDowngradeRank(result) {
			picked = withDryRunNote(picked, t)
		}
		result = picked
		if result.Decision == DecisionBlock {
			break
		}
	}
	return result
}

// withDryRunNote is r with a dry_run note saying how t reached its program.
func withDryRunNote(r EvalResult, t dryrun.Text) EvalResult {
	rule := ""
	if len(r.TriggeredRules) > 0 {
		rule = r.TriggeredRules[0]
	}
	// Clipped first: r's slice may share a backing array with another
	// reading's record.
	r.Notes = analyzer.AppendNote(slices.Clip(r.Notes), analyzer.Note{Kind: analyzer.NoteDryRun, Rule: rule, Detail: t.Describe()})
	return r
}
