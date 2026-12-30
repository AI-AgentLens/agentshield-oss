package policy

import "github.com/AI-AgentLens/agentshield/internal/shellparse"

// EvaluatePastNesting is the engine's decision on a command the nesting bound
// stopped (shellparse.MaxNesting, #4788, ADR-067): BLOCK, and as every BLOCK
// in audit-only mode AUDIT with OriginalDecision BLOCK. Two things keep it a
// BLOCK there, because nesting added to a command must not turn a BLOCK that
// stands in that mode into a record:
//
//   - the command's text names AgentShield or a self-protection target
//     (mcp.ShellSelfProtectionKeep), which needs no parse;
//   - the policy lists rules to enforce (enforce_rules). None of them read the
//     command, so whether one would have stopped it is not known.
func (e *Engine) EvaluatePastNesting(command string, err *shellparse.ChainTooLongError) EvalResult {
	r := EvalResult{
		Decision:       DecisionBlock,
		TriggeredRules: []string{shellparse.NestingRuleID},
		Reasons:        []string{err.Error()},
		TaxonomyRefs:   []string{},
	}
	blockDecidedBy(&r, false, shellparse.NestingRuleID)
	if kept, why := e.keepsSelfProtectionBlock(command, r, nil, "", false); kept {
		r = e.keptRecord(command, r, why)
	} else if e.mode == "audit-only" && e.policy != nil && len(e.policy.EnforceRules) > 0 && len(e.enforcedDeciders(r)) == 0 {
		r = keptUnder(r, keptFor{why: unreadByEnforceRules, by: EnforceRulesRuleID})
	} else {
		r = e.applyMode(r)
	}
	r.Explanation = buildExplanation(r)
	return r
}

// unreadByEnforceRules is the reason a BLOCK past the nesting bound stands in
// audit-only mode under a policy that lists rules to enforce. It names none:
// none matched.
const unreadByEnforceRules = "The rules on the enforce list (enforce_rules in the policy file) could not read this command, so it is stopped."
