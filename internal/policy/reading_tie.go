package policy

import (
	"slices"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// Names on an AUDIT tie between two readings of one command (ADR-043, #5544).
//
// The reading layers keep one record of two. When both are a plain AUDIT, the
// rules only the other reading names are true of the command too, so they go on
// its record, after everything it holds.
//
// Evidence only, and append only:
//   - A layer never writes such a name on the record it returns. It notes it
//     beside the record (withTiedRules, EvalResult.tied), and the outermost
//     layer (EvaluateDryRun; EvaluateFacts for a dialect lane) appends the noted
//     names once, after its own (withTiedNames). Until then
//     every layer, the dry run included, picks between and adds to the records
//     it had before this rule existed, so the final record is that one with
//     names after it: rules, reasons, nodes and notes.
//   - Written on the record at each tie, a name of the as-written text went in
//     ahead of the rules the dry run recovers, and a rule already there kept the
//     dry run from writing its note (Opus pass 1).
//   - Only a plain AUDIT gets a name. A record another reading raises is
//     dropped with its notes, as its own rules are.

// tiedRules are rules with their reasons, position by position, and their
// taxonomy refs.
type tiedRules struct {
	rules, reasons, taxonomy []string
	// notes are the dry run's, on the texts that earned only noted names.
	notes []analyzer.Note
}

// withTiedRules is r, the record a tie between two readings of a command keeps,
// with the rules other, the reading it drops, names and r does not noted in
// r.tied, those other's own ties noted included. Only a plain tie notes any:
// both sides plainAudit, and other not unearned. Nothing else in r changes.
func withTiedRules(r, other EvalResult) EvalResult {
	if tiesNameNothing || other.unearned || !plainAudit(r) || !plainAudit(other) {
		return r
	}
	r.tied = r.tied.with(r.TriggeredRules, tiedRules{rules: other.TriggeredRules, reasons: other.Reasons, taxonomy: other.TaxonomyRefs})
	r.tied = r.tied.with(r.TriggeredRules, other.tied)
	return r
}

// with is t and the rules of more that neither named nor t holds, each once,
// and more's refs when there is such a rule.
func (t tiedRules) with(named []string, more tiedRules) tiedRules {
	// Clipped: t may share a backing array with another reading's.
	out := tiedRules{slices.Clip(t.rules), slices.Clip(t.reasons), slices.Clip(t.taxonomy), t.notes}
	for i, id := range more.rules {
		if slices.Contains(named, id) || slices.Contains(out.rules, id) {
			continue
		}
		reason := ""
		if i < len(more.reasons) {
			reason = more.reasons[i]
		}
		out.rules, out.reasons = append(out.rules, id), append(out.reasons, reason)
	}
	if len(out.rules) == len(t.rules) {
		return t
	}
	for _, ref := range more.taxonomy {
		if ref != "" && !slices.Contains(out.taxonomy, ref) {
			out.taxonomy = append(out.taxonomy, ref)
		}
	}
	return out
}

// withTiedNames is r with the names its ties noted on the record, after
// everything it holds, when r is a plain AUDIT. r.tied is cleared, so a second
// call adds nothing.
func withTiedNames(r EvalResult) EvalResult {
	tied := r.tied
	r.tied = tiedRules{}
	if !plainAudit(r) {
		return r
	}
	for _, n := range tied.notes {
		r.Notes = analyzer.AppendNote(slices.Clip(r.Notes), n)
	}
	return withNamesAfter(r, tied)
}

// WithNamesAfter is withNamesAfter for a caller that combines whole records:
// the lanes' combiner, whose names other readings of the call matched
// (route.Combined.Also, ADR-065).
func (r EvalResult) WithNamesAfter(rules, reasons, taxonomy []string) EvalResult {
	return withNamesAfter(r, tiedRules{rules: rules, reasons: reasons, taxonomy: taxonomy})
}

// NamesUnearned reports that no other record may take a name from r
// (EvalResult.unearned, ADR-043).
func (r *EvalResult) NamesUnearned() bool { return r.unearned }

// FlooredAtAudit is r, an ALLOW, raised to AUDIT because part of the call was
// not read. Its rules decided ALLOW, so they are no name for an AUDIT record.
func (r EvalResult) FlooredAtAudit() EvalResult {
	r.Decision, r.OriginalDecision, r.unearned = DecisionAudit, "", true
	return r
}

// tiesNameNothing turns withTiedRules off, so a test can compare every record
// with the one the layers made before any tie noted a name
// (reading_audit_tie_test.go). The dry run's own names stay (ADR-034).
var tiesNameNothing bool
