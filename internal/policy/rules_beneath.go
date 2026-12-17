package policy

import "slices"

// Rules beneath a protected-path BLOCK (#5329).
//
// The protected-path check answers before the rule pipeline runs, so a rule
// that would also decide BLOCK on the same command never reached the record:
// `cat` of a private key under ~/.ssh recorded protected-path alone, never
// sec-block-ssh-private, and an install in audit-only mode saw no hits for the
// rule it could have put on its enforce list. In audit-only mode the engine
// already asks the rest of the evaluation of such a command
// (keepsMaskedSelfProtectionBlock: the same command, paths and readings with
// the early check skipped). The rules that decided BLOCK there are now put on
// the record, after everything it held.
//
// Evidence only, and append only:
//   - No decision, original decision or kept BLOCK changes, and neither does
//     what a kept BLOCK is credited to. The record the engine made before is a
//     prefix of the new one: its rules, its reasons and its taxonomy refs.
//     rules[0], the rule an uploaded event is credited to, stays first.
//   - The rules are appended once, by EvaluateWithParsedCwd, after every
//     reading layer has picked its result. The layers pick between readings by
//     their records (caseFoldResult's superset test) and append the
//     enforce_rules marker when they raise a tie (keptOnTie), so an addition
//     inside one reading could move which reading's record is returned, or put
//     a rule in front of that marker.
//   - Enforce mode is untouched: the rest of the evaluation is never asked
//     there, so nothing is added. A path BLOCK returns fast in enforce mode,
//     and a second pipeline run could push a slow command past the hook's
//     decision budget, turning a BLOCK into the fail-safe AUDIT.
//   - No evaluation is added. An engine that does not already ask the rest of
//     the evaluation (no self-protection keep and no enforce list, or a BLOCK
//     the path check's own keep already kept) records as before.

// rulesBeneath are the rules that decided BLOCK in the rest of the evaluation
// of a command the protected-path check decided before the pipeline, each with
// its reason, and their taxonomy refs (#5329).
type rulesBeneath struct {
	rules, reasons, taxonomy []string
	// nodes are each rule's own node, as the rest of the evaluation noted it
	// (EvalResult.nodes), for keptOnTie's lead (#5374, ledByListed). Never
	// appended to the record by withRulesBeneath.
	nodes []ruleNode
}

// recordLabel reports whether id is one of the entries the engine writes on a
// record that is not a rule that fired: the self-protection lead, the
// enforce_rules marker, the designated-consumer note. None is a rule beneath,
// and none contributes a taxonomy node.
func recordLabel(id string) bool {
	return id == SelfProtectRuleID || id == EnforceRulesRuleID || id == ProtectedPathConsumerRuleID
}

// rulesBeneathOf returns the rules that decided m's BLOCK, m being the rest of
// the evaluation (evaluateFrom with protectedFirst false). They are m's
// deciders, the findings that decided before audit-only mode lowered or kept
// it, never a rule that only recorded under it, and never a record label. Each
// keeps the reason m's record gives it at its first appearance.
//
// The taxonomy refs are m's when every rule on m's record decided: they are
// then the nodes of the rules returned or of rules the caller's record already
// names. When m's record also carries a rule that only recorded (a raise onto
// a lower record: the substitution post-pass, the carrier-body raise), m's
// refs mix in that rule's node, which nothing here can tell apart, so none is
// returned. An absent node is better than a guessed one.
//
// A record whose reasons do not pair with its rules returns nothing.
func rulesBeneathOf(m EvalResult) rulesBeneath {
	if m.Decision != DecisionBlock && m.OriginalDecision != DecisionBlock {
		return rulesBeneath{}
	}
	// The engine appends a rule and its reason together everywhere except the
	// designated-consumer note, which can append two reasons for its one id,
	// last; positions before it still pair.
	if len(m.Reasons) < len(m.TriggeredRules) {
		return rulesBeneath{}
	}
	var out rulesBeneath
	for _, id := range m.deciders {
		if id == "" || recordLabel(id) || slices.Contains(out.rules, id) {
			continue
		}
		i := slices.Index(m.TriggeredRules, id)
		if i < 0 {
			continue
		}
		out.rules = append(out.rules, id)
		out.reasons = append(out.reasons, m.Reasons[i])
		if n := m.nodeOf(id); n != "" {
			out.nodes = append(out.nodes, ruleNode{id, n})
		}
	}
	if len(out.rules) == 0 {
		return rulesBeneath{}
	}
	for _, id := range m.TriggeredRules {
		if !recordLabel(id) && !slices.Contains(m.deciders, id) {
			return out
		}
	}
	out.taxonomy = m.TaxonomyRefs
	return out
}

// withRulesBeneath is r with the rules beneath its protected-path BLOCK
// (r.beneath) appended: each rule its record does not name yet, with its
// reason, in the order the rest of the evaluation decided them, then their
// taxonomy refs that r does not carry yet. Nothing in r's record moves, and
// nothing else changes. r.beneath is cleared, so a second call adds nothing.
func withRulesBeneath(r EvalResult) EvalResult {
	b := r.beneath
	r.beneath = rulesBeneath{}
	var rules, reasons []string
	for i, id := range b.rules {
		if slices.Contains(r.TriggeredRules, id) || slices.Contains(rules, id) {
			continue
		}
		rules = append(rules, id)
		reasons = append(reasons, b.reasons[i])
	}
	if len(rules) == 0 {
		return r
	}
	// Clipped first: r's slices may share a backing array with another
	// result's (a reading layer's), which an append in place would overwrite.
	r.TriggeredRules = append(slices.Clip(r.TriggeredRules), rules...)
	r.Reasons = append(slices.Clip(r.Reasons), reasons...)
	for _, ref := range b.taxonomy {
		if ref != "" && !slices.Contains(r.TaxonomyRefs, ref) {
			r.TaxonomyRefs = append(slices.Clip(r.TaxonomyRefs), ref)
		}
	}
	r.Explanation = buildExplanation(r)
	return r
}
