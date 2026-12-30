package policy

import (
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/dryrun"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// actionOperandReading is result, what every other reading decided about
// command, or what the `action:` rules decide about the arguments command
// computes, when that is stricter (ADR-047, #5579).
//
// An action rule names a program and its arguments, and reads the arguments
// as written. In `for f in <path>; do cat "$f"; done` the argument is `$f`.
// dryrun.Operands says what cat would be given, and the action rules are asked
// about that command.
//
// # Only action rules
//
// A computed command has lost its quoting, and the other rules read quoting.
// Judged by all rules, 35 true negatives of the corpus were stopped
// (EvaluateDryRun has the example). An action rule asks which program gets
// which word, and that is what the run computed. Its own vetoes (flags_none,
// args_none) are asked about the same words.
//
// # Raise only
//
// result is complete before this starts, and is replaced only when the action
// rules decide strictly more (stricterResult). On a plain AUDIT tie their names
// are added to the record, as the dry run adds a recovered text's (ADR-034).
//
// # Cost
//
// No evaluation of the pipeline. A command that BLOCKs, that holds no
// expansion, or that names no program of an action rule pays a text scan. Any
// other pays one operand run, bounded as the dry run is, and for each computed
// command (dryrun.MaxOperandCommands) a parse and the action rules.
//
// The regex-only path has no action rules, so it has no such reading.
func (e *Engine) actionOperandReading(command, cwd string, result EvalResult) (out EvalResult) {
	rules := e.registry.ActionRules()
	if rules == nil || result.Decision == DecisionBlock || !strings.ContainsAny(command, "$`") || !rules.MayName(command) {
		return result
	}
	defer func() {
		if recover() != nil {
			out = result
		}
	}()
	lines, stop := dryrun.Operands(command, cwd)
	if stop == "parse error" {
		// As dryRunScript: the same command in a spelling bash parses.
		if zr, _ := shellparse.ZshOrUnparsedReading(command); zr != "" {
			lines, _ = dryrun.Operands(zr, cwd)
		}
	}
	if dv := zshDivergentScript(command); dv != "" {
		more, _ := dryrun.Operands(dv, cwd)
		lines = append(lines, more...)
	}
	out = result
	for _, line := range lines {
		abandon.Checkpoint()
		if !rules.MayName(line) {
			continue
		}
		// A program's name in capitals runs the program on macOS (#5379).
		for _, spelling := range []string{line, shellparse.FoldCommandWordCase(line)} {
			if spelling == "" {
				continue
			}
			r, ok := e.decideActionRules(rules, spelling, cwd)
			if !ok {
				continue
			}
			out = withRecovered(out, r, dryrun.Text{Reach: dryrun.ComputedArgs})
			if out.Decision == DecisionBlock {
				return out
			}
		}
	}
	return out
}

// decideActionRules is what the action rules alone decide about command, in
// the engine's mode and with the record any BLOCK gets (evaluateFrom's
// finish). ok is false when no rule matches.
func (e *Engine) decideActionRules(rules *analyzer.ActionRules, command, cwd string) (r EvalResult, ok bool) {
	combined, ok := rules.Decide(command, e.homeDir, string(e.policy.Defaults.Decision))
	if !ok {
		return r, false
	}
	r = EvalResult{
		Decision:       Decision(combined.Decision),
		TriggeredRules: combined.TriggeredRules,
		Reasons:        combined.Reasons,
		TaxonomyRefs:   combined.TaxonomyRefs,
	}
	if r.Decision == DecisionBlock {
		blockDecidedBy(&r, false, combined.TriggeredRules...)
		for _, f := range combined.Findings {
			if f.Decision == string(DecisionBlock) && slices.Contains(combined.TriggeredRules, f.RuleID) {
				noteNode(&r, f.RuleID, f.TaxonomyRef)
			}
		}
	}
	if kept, why := e.keepsSelfProtectionBlock(command, r, nil, cwd, false); kept {
		r = e.keptRecord(command, r, why)
	} else {
		r = e.applyMode(r)
	}
	r.Explanation = buildExplanation(r)
	return r, true
}
