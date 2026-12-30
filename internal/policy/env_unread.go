package policy

import (
	"slices"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// floorUnreadEnv is r, or, when r is an ALLOW and an env in command runs
// something the engine has no reading of (shellparse.UnreadEnv), what the
// policy decides about a command no rule matches (#5587, ADR-048).
//
// # The gap
//
// An ALLOW rule matches the program wherever it stands. The words between env
// and the program are read by EvaluateEnvAssignment, which raises the ALLOW
// when they are an assignment or a wrapper some rule records. In the spellings
// it cannot read (`env $(cat f) sudo prog`, `xargs env NAME=value prog`) the
// ALLOW stood, although nothing had looked at those words.
//
// # What it does
//
// An ALLOW becomes the default decision, with no rule named and an env_unread
// note saying why. Under the REQUIRE_APPROVAL default of
// configs/default_policy.yaml that is an approval, as it is for any command no
// rule matches. Every other result is returned untouched, so this only raises,
// and only an ALLOW. It is not a finding: it does not say that the words are
// dangerous, only that an ALLOW was given without reading them.
//
// It never BLOCKs. Under a policy whose default is BLOCK the result is AUDIT.
//
// # Cost
//
// No evaluation. A result that is not an ALLOW pays a comparison, an ALLOW
// without the word env a byte scan, one with it a parse.
func (e *Engine) floorUnreadEnv(command string, r EvalResult) EvalResult {
	floor := e.policy.Defaults.Decision
	if floor == DecisionBlock {
		floor = DecisionAudit
	}
	if r.Decision != DecisionAllow || decisionSeverity(floor) <= decisionSeverity(DecisionAllow) {
		return r
	}
	why := shellparse.UnreadEnv(command)
	if why == "" {
		return r
	}
	floored := e.applyMode(EvalResult{
		Decision:       floor,
		TriggeredRules: []string{},
		Reasons:        []string{},
		TaxonomyRefs:   []string{},
		// Clipped: r's notes may share a backing array with another reading's.
		Notes:     analyzer.AppendNote(slices.Clip(r.Notes), analyzer.Note{Kind: analyzer.NoteEnvUnread, Detail: why}),
		unreadEnv: true,
	})
	floored.Explanation = buildExplanation(floored)
	return floored
}
