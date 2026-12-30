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
	// reading only when strictly more restrictive (stricterResult), and on a
	// plain AUDIT tie add its rules to the record (ADR-034).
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
//     `bash -c` twin;
//   - a file the command itself wrote earlier (a redirection, cat, tee),
//     when a later statement runs it: `bash FILE`, `source FILE`, `./FILE`
//     (#5444). A structural rule reads the parsed command, and a script
//     written into a file is data to cat or echo there. The dry run keeps
//     what was written in its own memory, for that run only, and returns
//     these texts after every other (side readings: they never steer the
//     run, internal/dryrun/files.go).
//
// Beside what the run recovers, this layer reads the program a shell or eval
// gets from `$(cat <<'EOF' … EOF)` and the ones written out where the run
// does not reach them (shellparse.ShellPrograms, #5590, #5555, ADR-053).
//
// zsh's command-word spellings (noglob, nocorrect, -, repeat N, =name) are
// read through, as the engine reads them (#4597).
//
// It never re-judges a literally named command from its expanded arguments,
// except by the `action:` rules alone (actionOperandReading, ADR-047). The
// spike tried it with every rule and put 35 true negatives at BLOCK: rules read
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
// an allowed command naming no rule. At an equal decision the as-written
// record is kept, and only a plain AUDIT tie adds to it (withRecoveredRules,
// ADR-034): no decision can change there. The layer below never calls this
// one, so a recovered text is not dry-run again.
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
// On a plain AUDIT tie (ADR-034, #5544) the as-written record stays first and
// the recovered text's rules follow it, with the same note, so the record of a
// wrapped command names what its payload names when typed on its own. The
// names the other layers' ties noted (ADR-043) follow those, appended here
// because this is the outermost layer. They have no note: those layers read the
// same command spelled another way, and this one reads a second command.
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
		return withTiedNames(asWritten)
	}
	return withTiedNames(e.actionOperandReading(command, cwd, e.dryRunReadings(command, paths, cwd, asWritten)))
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
// the Mac's shell runs could not (TestZshReadingParity). A command both parsers
// reject is run as its statements (shellparse.UnparsedReading, #5613).
func dryRunScript(command, cwd string) (dryrun.Result, string) {
	found := dryRunFor(command, cwd)
	if found.Stop == "parse error" {
		if zr, _ := shellparse.ZshOrUnparsedReading(command); zr != "" {
			return dryRunFor(zr, cwd), zr
		}
	}
	return found, command
}

// zshDivergentScript is the zsh reading of a command that the bash parser
// accepts with another meaning (shellparse.ZshDivergentReading, ADR-014),
// or "". A command with none of its spellings pays one text scan.
func zshDivergentScript(command string) string {
	if !shellparse.ZshDivergentCandidate(command) {
		return ""
	}
	reading, unparsed := shellparse.ZshOrUnparsedReading(command)
	if unparsed && reading != "" {
		if dv := shellparse.ZshDivergentReading(reading, ""); dv != "" {
			return dv
		}
		reading = ""
	}
	return shellparse.ZshDivergentReading(command, reading)
}

// dryRunOwnAndSide splits a dry run's texts into its own and its side
// readings' (found.Side, the last ones; ADR-012).
func dryRunOwnAndSide(found dryrun.Result) (own, side []dryrun.Text) {
	own = found.Texts
	if n := found.Side; n > 0 && n <= len(found.Texts) {
		own, side = found.Texts[:len(found.Texts)-n], found.Texts[len(found.Texts)-n:]
	}
	return own, side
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
		if p := recover(); p != nil {
			shellparse.RethrowNestingBound(p)
			result = asWritten
		}
	}()
	// No checkpoint here: the dry run is bounded on its own (its budgets),
	// and one here would stand at the end of the as-written evaluation,
	// where main has none (the watchdog's unit test measures between them).
	found, script := dryRunScript(command, cwd)
	// The zsh spellings the bash parser accepts with another meaning
	// (#5377, #5378, ADR-014) are dry-run as zsh reads them too, beside the
	// command: `$commands[bash] -c "<payload>"` hands its payload to a shell
	// only in that reading. Its texts are added, never put in place of the
	// command's, so this can only raise.
	scripts := []string{command, script}
	// The run's own texts, then its side readings' (#5444, ADR-012): the
	// own texts are judged exactly as before side readings existed, the
	// amplification check included, and the side texts only after them.
	own, side := dryRunOwnAndSide(found)
	traps := found.Traps
	if dv := zshDivergentScript(command); dv != "" {
		dvFound := dryRunFor(dv, cwd)
		dvOwn, dvSide := dryRunOwnAndSide(dvFound)
		traps = append(slices.Clip(traps), dvFound.Traps...)
		own = append(slices.Clip(own), dvOwn...)
		side = append(slices.Clip(side), dvSide...)
		found.Texts = append(slices.Clip(own), side...)
		scripts = append(scripts, dv)
	}
	// On a case-insensitive disk `ECHO '<script>' | BASH` runs both programs, and
	// the dry run knows them in lower case only (#5609, ADR-013). The command
	// with its program words lowered is dry-run too, and its texts are added the
	// same way. A builtin exists in lower case only, so what a lowered `EVAL`
	// gives can raise the decision and adds no name to the record.
	unearned, plain := map[string]bool{}, script
	if folded, builtin := shellparse.FoldCommandWordCaseBuiltins(script); folded != "" {
		foldFound := dryRunFor(folded, cwd)
		for _, t := range foldFound.Texts {
			if !slices.ContainsFunc(found.Texts, func(o dryrun.Text) bool { return o.Text == t.Text }) {
				side = append(slices.Clip(side), t)
				unearned[t.Text] = builtin
			}
		}
		found.Texts = append(slices.Clip(own), side...)
		for _, t := range foldFound.Traps {
			if !slices.ContainsFunc(traps, func(o dryrun.Text) bool { return o.Text == t.Text }) {
				traps = append(slices.Clip(traps), t)
				unearned[t.Text] = builtin
			}
		}
		scripts, plain = append(scripts, folded), folded
	}
	// The programs the parsed command hands to a shell (ADR-053): the ones that
	// hold what `$(cat <<'EOF' … EOF)` prints (#5590), which the dry run never
	// knows, and then the ones written out, which it misses where it does not
	// reach the call (#5555). Those can raise the decision and add no name to the
	// record: the shell may skip the call (`false && bash -c …`). Last of the side
	// texts, so they take nothing from a text the run found.
	substituted, literal := shellparse.ShellPrograms(plain)
	if found.Stop == "windows" {
		literal = nil // no run to complete: `bash -c` alone would be read more strictly than its twins
	}
	for i, text := range slices.Concat(substituted, literal) {
		if !slices.ContainsFunc(slices.Concat(found.Texts, traps), func(t dryrun.Text) bool { return strings.TrimSpace(t.Text) == text }) {
			reach := dryrun.SubstitutedProgram
			if i >= len(substituted) {
				reach = dryrun.LiteralProgram
				unearned[text] = true
			}
			side = append(slices.Clip(side), dryrun.Text{Text: text, Reach: reach})
			found.Texts = append(slices.Clip(own), side...)
		}
	}
	if len(found.Texts) == 0 && len(traps) == 0 &&
		!slices.ContainsFunc(scripts, func(s string) bool { return strings.Contains(s, "trap") }) {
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
	result, amplified, done := e.dryRunAmplification(command, own, cwd, result)
	if done {
		return result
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
	//
	// For the same reason a pipe in it into an interpreter keeps its finding
	// (ADR-023): `echo a > s.sh; bash -c 'npm test | bash s.sh'` wrote the
	// script outside the text, and `bash -c '…' > log` keeps its output.
	bodyCopy := *e.carrierBodyEngine().withoutTrustedSource()
	bodyCopy.recoveredText = true
	body := &bodyCopy
	// judge reads texts in order; it reports true once the call is decided
	// (a BLOCK) or the text budget is spent, and nothing more is read.
	judge := func(texts []dryrun.Text) bool {
		for _, t := range texts {
			abandon.Checkpoint()
			if slices.ContainsFunc(scripts, func(s string) bool { return strings.TrimSpace(t.Text) == strings.TrimSpace(s) }) {
				continue
			}
			if budget -= len(t.Text); budget < 0 {
				return true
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
			//
			// The one exception is the default decision that took the place of an
			// ALLOW because env runs something unread (#5587): the rule that
			// allowed the whole line read this text's words. It raises an ALLOW
			// and nothing else.
			//
			// A name only a tie between two readings of the text would add (r.tied)
			// is not such a rule: it follows the record on a tie, and never raises
			// an ALLOW.
			tie := plainAudit(result) && plainAudit(r)
			if tie && unearned[t.Text] {
				continue
			}
			if len(r.TriggeredRules) == 0 && !tie && (!r.unreadEnv || result.Decision != DecisionAllow) {
				continue
			}
			result = withRecovered(result, r, t)
			if result.Decision == DecisionBlock {
				return true
			}
		}
		return false
	}
	// The bodies of traps are looked for and judged when everything else has
	// been (#5547), and out of a budget of their own, so neither the text budget
	// nor the hook's time is spent on them before a text above is read.
	judgeTraps := func() EvalResult {
		if result.Decision == DecisionBlock {
			return result
		}
		// The amplification check comes first here too. Amplified bodies are
		// not read even when no rule ends the call: nothing read a trap's body
		// before #5547, so that lowers nothing, and reading them is what
		// spends the hook's time.
		bodies := withLiteralTrapBodies(traps, scripts, found.Texts, cwd)
		var amplified bool
		if result, amplified, _ = e.dryRunAmplification(command, bodies, cwd, result); amplified {
			return result
		}
		budget = maxDryRunTextBytes
		judge(bodies)
		return result
	}
	if judge(own) || len(side) == 0 {
		return judgeTraps()
	}
	// The side texts are put to the amplification check before any is read,
	// counted with the run's own: together they are the shell input the
	// command builds. Skipped when the own texts alone were amplified: that
	// check already ran, and its rule did not end the call.
	if !amplified {
		if result, _, done = e.dryRunAmplification(command, found.Texts, cwd, result); done {
			return result
		}
	}
	judge(side)
	return judgeTraps()
}

// withLiteralTrapBodies is found, the trap bodies the dry run returned, and
// after them at most dryrun.MaxTexts more: the ones written as literals in
// scripts (the command as the shells read it), in the texts recovered from it
// and in those bodies themselves (#5547, ADR-035). The dry run returns only the
// traps it reaches. A trap in a branch it does not take, in a function nothing
// calls, or in a command it refuses or stops in, is one the shell may still set.
// Such a body is a command of its own, so it is dry-run as one, and what that
// finds is judged with it.
func withLiteralTrapBodies(found []dryrun.Text, scripts []string, texts []dryrun.Text, cwd string) []dryrun.Text {
	seen, read := map[string]bool{}, slices.Clone(scripts)
	for _, t := range slices.Concat(texts, found) {
		seen[strings.TrimSpace(t.Text)] = true
		read = append(read, t.Text)
	}
	traps := slices.Clip(found)
	for i, bodies := 0, 0; i < len(read); i++ {
		for _, body := range shellparse.LiteralTrapBodies(read[i]) {
			key := strings.TrimSpace(body)
			if seen[key] || bodies == dryrun.MaxTexts {
				continue
			}
			seen[key] = true
			bodies++
			run := dryRunFor(body, cwd)
			traps = append(traps, dryrun.Text{Text: body, Reach: dryrun.TrapBody})
			traps = append(append(traps, run.Texts...), run.Traps...)
			read = append(read, body)
		}
	}
	return traps
}

// dryRunAmplification puts command to the amplification rule (ADR-006) when
// texts amplify it, and returns result with the rule's decision kept when
// stricter. amplified says whether texts amplify the command; done, that a
// BLOCK that stands decides the call and no text is to be read.
func (e *Engine) dryRunAmplification(command string, texts []dryrun.Text, cwd string, result EvalResult) (_ EvalResult, amplified, done bool) {
	total, amplified := dryRunAmplified(command, texts)
	if !amplified {
		return result, false, false
	}
	if r := e.evaluate(dryRunAmplifiedSentinel, nil, nil, cwd, false, false); len(r.TriggeredRules) > 0 {
		r.Notes = analyzer.AppendNote(slices.Clip(r.Notes), analyzer.Note{
			Kind:   analyzer.NoteDryRun,
			Rule:   r.TriggeredRules[0],
			Detail: fmt.Sprintf("the command builds %d bytes of shell input from %d", total, len(command)),
		})
		r.unearned = true // the sentinel is not the command's text
		result = stricterResult(result, r)
		if result.Decision == DecisionBlock && result.OriginalDecision == "" {
			return result, true, true
		}
	}
	return result, true, false
}

// withRecovered is the dry run's combine step: result, or r, the reading of t,
// when it is strictly stricter, with the note saying how t got there. On a
// plain AUDIT tie it is result with r's rules added (ADR-034).
func withRecovered(result, r EvalResult, t dryrun.Text) EvalResult {
	picked := stricterResult(result, r)
	switch {
	case picked.Decision != result.Decision || preDowngradeRank(picked) != preDowngradeRank(result):
		return withDryRunNote(picked, t)
	case plainAudit(result) && plainAudit(r):
		named, known := len(picked.TriggeredRules), len(result.tied.rules)
		picked = withRecoveredRules(picked, r, t)
		// The text earns only names its own further readings add: its note
		// waits with them, once, under the first (ADR-043). The operand
		// reading's result has none: only the action rules made it.
		if len(picked.TriggeredRules) == named && len(picked.tied.rules) > known {
			picked.tied.notes = append(slices.Clip(picked.tied.notes), dryRunNoteFor(picked.tied.rules[known], t))
		}
	}
	return picked
}

// plainAudit reports that r decided AUDIT and nothing else is behind it: not a
// BLOCK or an approval that audit-only mode lowered, and no keep's result.
func plainAudit(r EvalResult) bool {
	return r.Decision == DecisionAudit && r.OriginalDecision == "" && r.kept == (keptFor{})
}

// withRecoveredRules is r, the record a plain AUDIT tie kept, with the rules
// recovered, the reading of t, names and r does not (ADR-034). They follow r's
// own, so the first rule never moves unless there was none. The dry_run note
// names the first rule added. With nothing to add, r is returned unchanged.
func withRecoveredRules(r, recovered EvalResult, t dryrun.Text) EvalResult {
	n := len(r.TriggeredRules)
	r = withNamesAfter(r, tiedRules{rules: recovered.TriggeredRules, reasons: recovered.Reasons, taxonomy: recovered.TaxonomyRefs})
	if len(r.TriggeredRules) == n {
		return r
	}
	return withDryRunNoteFor(r, r.TriggeredRules[n], t)
}

// withNamesAfter is r with the rules more names and r does not, after r's own.
// Each reason stays beside its rule: a reason of r's that belongs to no rule
// goes after them. With nothing to add, r is returned unchanged. It never
// changes a decision, and RulesBeforeRecovered still returns the rules r had.
func withNamesAfter(r EvalResult, more tiedRules) EvalResult {
	var rules, reasons []string
	for i, id := range more.rules {
		if slices.Contains(r.TriggeredRules, id) || slices.Contains(rules, id) {
			continue
		}
		rules = append(rules, id)
		reason := ""
		if i < len(more.reasons) {
			reason = more.reasons[i]
		}
		reasons = append(reasons, reason)
	}
	if len(rules) == 0 {
		return r
	}
	// New slices, never an append in place: r's may share a backing array
	// with another reading's record.
	paired := min(len(r.TriggeredRules), len(r.Reasons))
	r.Reasons = slices.Concat(r.Reasons[:paired], reasons, r.Reasons[paired:])
	r.TriggeredRules = slices.Concat(r.TriggeredRules, rules)
	r.recovered += len(rules)
	r.TaxonomyRefs = slices.Clone(r.TaxonomyRefs)
	for _, ref := range more.taxonomy {
		if ref != "" && !slices.Contains(r.TaxonomyRefs, ref) {
			r.TaxonomyRefs = append(r.TaxonomyRefs, ref)
		}
	}
	r.Explanation = buildExplanation(r)
	return r
}

// RulesBeforeRecovered are r's rules without the ones withNamesAfter added:
// the rules of the reading the record was kept from. A combiner that keeps one
// of several records by asking which names a rule asks it of these
// (assembly.ShellVerdict and FactsVerdict, for route.Combine). So an added name
// stays on its own record and never takes the receipt from a lane whose own
// rule the call records (ADR-034).
func (r *EvalResult) RulesBeforeRecovered() []string {
	n := len(r.TriggeredRules) - r.recovered
	if r.recovered <= 0 || n < 0 {
		return r.TriggeredRules
	}
	return r.TriggeredRules[:n:n]
}

// withDryRunNote is r with a dry_run note saying how t reached its program,
// under r's first rule.
func withDryRunNote(r EvalResult, t dryrun.Text) EvalResult {
	rule := ""
	if len(r.TriggeredRules) > 0 {
		rule = r.TriggeredRules[0]
	}
	return withDryRunNoteFor(r, rule, t)
}

// withDryRunNoteFor is withDryRunNote under rule.
func withDryRunNoteFor(r EvalResult, rule string, t dryrun.Text) EvalResult {
	// Clipped first: r's slice may share a backing array with another
	// reading's record.
	r.Notes = analyzer.AppendNote(slices.Clip(r.Notes), dryRunNoteFor(rule, t))
	return r
}

func dryRunNoteFor(rule string, t dryrun.Text) analyzer.Note {
	return analyzer.Note{Kind: analyzer.NoteDryRun, Rule: rule, Detail: t.Describe()}
}
