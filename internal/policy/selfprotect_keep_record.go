package policy

import (
	"slices"
	"strings"
)

// The record of a BLOCK the audit-only keep kept (#5089).
//
// In audit-only mode every BLOCK is lowered to AUDIT except the ones the keep
// (SelfProtectionKeep) accepts. When a self-protection rule decided the BLOCK,
// its record already names why it stands. When the keep accepted it for
// another reason, its rules are ordinary ones that audit-only mode lowers
// everywhere else: `mkfs.ext4 /dev/sda1; rm ~/.agentshield/policy.yaml` BLOCKed
// with the receipt ts-block-mkfs on the filesystem-format node, on a host
// configured not to block filesystem creation. The keep's reason is what
// decided, so it leads the record, under SelfProtectRuleID, and the rules that
// fired stay on the record after it.
//
// Evidence only. Nothing here runs unless the keep has already kept the
// BLOCK, and nothing here changes a decision. Enforce mode never reaches it.
// SelfProtectRuleID contributes no taxonomy node: the keep's command reading
// counts any command that is not, as a whole, a plain read, so it does not
// tell a read from a write, and an absent node is better than a guessed one
// (#4666). The rules after it keep their own nodes.

// SelfProtectKeptReasonPrefix starts the reason the keep gives for a BLOCK
// whose rules do not say why it stands. mcp.ShellSelfProtectionKeep writes
// the reasons; ruleKeptReason and managedFactsKeptReason write the engine's;
// mcp.PolicyEvaluator.ApplyModeKeepingSelfProtection writes the tool-call
// surfaces' (#5095).
const SelfProtectKeptReasonPrefix = "Self-protection keeps this BLOCK in audit-only mode: "

// keptFor is a BLOCK's provenance in audit-only mode: why it was not lowered.
// It is set where that is decided, so no layer has to guess it from rule ids:
// a customer rule may reuse SelfProtectRuleID, and a managed lane's own
// self-protection BLOCK records SelfProtectRuleID without any keep (Codex
// pass 1 on #5091).
type keptFor struct {
	// why is the reason the BLOCK stands, worded as the lead of a record:
	// the keep's own reason, or, when a self-protection rule decided, a
	// reason naming that rule (ruleKeptReason), or a managed lane's
	// self-protection reading (managedFactsKeptReason). keptOnTie leads the
	// reading it raises for this BLOCK with it. "" on every other result,
	// and on every result in enforce mode.
	why string
	// led reports that the record's first entry is the lead
	// keptForSelfProtection put there, not a rule that fired.
	led bool
	// by is EnforceRulesRuleID for a BLOCK the policy's enforce_rules kept
	// (#5302), "" for one the self-protection keep kept. keptOnTie raises a
	// reading for this BLOCK under the same keep, so a tie never relabels why
	// a BLOCK stands.
	by string
	// trailed reports that the record ends with the enforce_rules marker
	// (EnforceRulesRuleID and its reason) keptByEnforceRules put there.
	trailed bool
	// ids are the listed rules that kept a BLOCK the policy's enforce_rules
	// kept (by EnforceRulesRuleID), the ids its marker names, joined by a
	// newline, which no rule id holds; a string so keptFor stays comparable.
	// keptOnTie leads the reading it raises for this BLOCK with them (#5374,
	// listed). "" otherwise.
	ids string
}

// listedEvidence returns the reason and node r gives id, a listed rule that
// kept r's BLOCK: from r's record, else from the rules beneath it.
func (r EvalResult) listedEvidence(id string) (reason, node string, ok bool) {
	if i := slices.Index(r.TriggeredRules, id); i >= 0 && i < len(r.Reasons) {
		return r.Reasons[i], r.nodeOf(id), true
	}
	if i := slices.Index(r.beneath.rules, id); i >= 0 && i < len(r.beneath.reasons) {
		for _, n := range r.beneath.nodes {
			if n.rule == id {
				node = n.node
			}
		}
		return r.beneath.reasons[i], node, true
	}
	return "", "", false
}

// listedIDs joins ids for keptFor.ids.
func listedIDs(ids []string) string { return strings.Join(ids, "\n") }

// listed returns the ids in k.ids.
func (k keptFor) listed() []string {
	if k.ids == "" {
		return nil
	}
	return strings.Split(k.ids, "\n")
}

// keptForSelfProtection is r, a BLOCK that stands for why, with why first on
// its record under SelfProtectRuleID, and why as its provenance. why "" (a
// self-protection rule decided) and a record the keep already led return r
// unchanged. A record that names SelfProtectRuleID for another reason (a
// customer rule under that id) keeps its record and takes the provenance.
func keptForSelfProtection(r EvalResult, why string) EvalResult {
	return keptUnder(r, keptFor{why: why})
}

// keptUnder is r kept by the keep k names (k.by) for k.why:
// keptForSelfProtection for "", which leads the record with why under
// SelfProtectRuleID; for EnforceRulesRuleID the record keeps the rules that
// decided first and ends with the marker (TrailEnforcedRecord, #5302). Only
// k's why, by and ids are taken, never its record flags. A record a keep
// already marked is returned unchanged.
func keptUnder(r EvalResult, k keptFor) EvalResult {
	if k.why == "" || r.kept.led || r.kept.trailed {
		return r
	}
	r.kept.why, r.kept.by, r.kept.ids = k.why, k.by, k.ids
	if k.by == EnforceRulesRuleID {
		r = leadWithDeciders(r)
		r.TriggeredRules, r.Reasons, r.kept.trailed = TrailEnforcedRecord(r.TriggeredRules, r.Reasons, k.why)
		return r
	}
	r.TriggeredRules, r.Reasons, r.kept.led = LeadKeptRecord(r.TriggeredRules, r.Reasons, k.why)
	return r
}

// LeadKeptRecord is the record of a BLOCK the keep kept for why, given the
// rules and reasons that fired: why first under SelfProtectRuleID, then the
// rules and reasons as they were, and led true. why "" (a self-protection
// rule decided, so the record already names it) and a record that names
// SelfProtectRuleID already (the managed middleware's, or a customer rule
// under that id) return rules and reasons unchanged, and led false. The
// taxonomy is the caller's and is not touched: SelfProtectRuleID contributes
// no node.
//
// The shell engine's keptForSelfProtection and the tool-call surfaces'
// mcp.PolicyEvaluator.ApplyModeKeepingSelfProtection (#5095) both lead with
// it, so the two records cannot drift.
func LeadKeptRecord(rules, reasons []string, why string) ([]string, []string, bool) {
	if why == "" {
		return rules, reasons, false
	}
	for _, id := range rules {
		if id == SelfProtectRuleID {
			return rules, reasons, false
		}
	}
	return append([]string{SelfProtectRuleID}, rules...), append([]string{why}, reasons...), true
}

// leadWithDeciders is r with the findings that decided its BLOCK (r.deciders)
// in front of the ones that only recorded under it (#5304): each group in
// its order, each rule with its reason, and the deciders' taxonomy nodes
// (r.nodes) in front of the other refs, in the order their rules now stand.
// The SaaS credits an event to its first rule and reads its first node, and
// a raise onto a lower record (the substitution post-pass, the carrier-body
// raise, the Unicode fold) leaves a rule that only recorded first. finish
// applies it to every BLOCK before any keep or the mode, so enforce mode and
// a record the policy's enforce_rules kept are ordered alike; keptUnder
// applies it again to a kept record, which changes nothing there.
//
// Order only: the rules, reasons and refs are the same ones. Reasons past
// the last rule (the designated-consumer note can add two for its one id)
// stay last. A record whose reasons do not pair with its rules (fewer
// reasons than rules) is returned unchanged rather than mismatched, as is a
// record that names no decider.
func leadWithDeciders(r EvalResult) EvalResult {
	if len(r.deciders) == 0 || len(r.Reasons) < len(r.TriggeredRules) {
		return r
	}
	var rules, reasons, restRules, restReasons []string
	for i, id := range r.TriggeredRules {
		if slices.Contains(r.deciders, id) {
			rules = append(rules, id)
			reasons = append(reasons, r.Reasons[i])
			continue
		}
		restRules = append(restRules, id)
		restReasons = append(restReasons, r.Reasons[i])
	}
	if len(rules) == 0 {
		return r
	}
	tail := r.Reasons[len(r.TriggeredRules):]
	r.TriggeredRules = append(rules, restRules...)
	r.Reasons = append(append(reasons, restReasons...), tail...)
	r.TaxonomyRefs = leadingRefs(r.TaxonomyRefs, r.nodesOf(rules, r.TaxonomyRefs))
	return r
}

// nodesOf returns the nodes noted for rules (r.nodes) that refs carries, in
// rules' order, without repeats.
func (r EvalResult) nodesOf(rules, refs []string) []string {
	var out []string
	for _, id := range rules {
		if n := r.nodeOf(id); n != "" && slices.Contains(refs, n) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// leadingRefs is refs with the ones in lead first, in lead's order, then the
// rest in their order; a node in lead that refs does not carry is added
// (ledByListed's, for a rule it puts on the record). A new slice, so a result
// that shares refs' backing array is untouched.
func leadingRefs(refs, lead []string) []string {
	if len(lead) == 0 {
		return refs
	}
	out := make([]string, 0, len(refs)+len(lead))
	out = append(out, lead...)
	for _, ref := range refs {
		if !slices.Contains(lead, ref) {
			out = append(out, ref)
		}
	}
	return out
}

// ledByListed is picked, a reading keptOnTie raises for a BLOCK the policy's
// enforce_rules kept in other's reading, with the listed rules that kept it
// (other.kept.ids) first (#5374): each with the reason and the node it has
// in other's record, and its own entry in picked's record, if any, moved
// rather than repeated. Then picked's own rules, reasons and refs follow, in
// their order. The SaaS credits an event to its first rule, and the record
// otherwise named a rule that is not listed under the marker that says the
// list kept the BLOCK, and its taxonomy. The listed rules join picked's
// deciders, first: with the listed rules alone, other's reading BLOCKs.
//
// A listed rule is read from other's record, or, when other is a
// protected-path BLOCK the rest of its evaluation kept (#4429), from the rules
// beneath it (#5329), which the record gets only once every reading layer
// has picked. A listed rule found in neither (or without a paired reason) is
// not added: no reason is better than a guessed one.
func ledByListed(picked, other EvalResult) EvalResult {
	if len(picked.Reasons) < len(picked.TriggeredRules) {
		return picked
	}
	var rules, reasons, nodes []string
	for _, id := range other.kept.listed() {
		if slices.Contains(rules, id) {
			continue
		}
		reason, node, ok := other.listedEvidence(id)
		if !ok {
			continue
		}
		rules = append(rules, id)
		reasons = append(reasons, reason)
		if node != "" {
			nodes = append(nodes, node)
			noteNode(&picked, id, node)
		}
	}
	if len(rules) == 0 {
		return picked
	}
	var restRules, restReasons []string
	for i, id := range picked.TriggeredRules {
		if !slices.Contains(rules, id) {
			restRules = append(restRules, id)
			restReasons = append(restReasons, picked.Reasons[i])
		}
	}
	tail := picked.Reasons[len(picked.TriggeredRules):]
	picked.TriggeredRules = append(rules, restRules...)
	picked.Reasons = append(append(reasons, restReasons...), tail...)
	picked.TaxonomyRefs = leadingRefs(picked.TaxonomyRefs, nodes)
	deciders := append([]string{}, rules...)
	for _, id := range picked.deciders {
		if !slices.Contains(deciders, id) {
			deciders = append(deciders, id)
		}
	}
	picked.deciders = deciders
	return picked
}

// TrailEnforcedRecord is the record of a BLOCK the policy's enforce_rules kept
// (#5302): the rules and reasons that fired, unchanged and first, so the rule
// that decided stays the record's first rule with its own reason and
// taxonomy (the SaaS attributes an event to its first rule), then
// EnforceRulesRuleID with why, the line naming the enforce list. Unlike the
// self-protection lead, the marker explains nothing the decided rule does not
// state; it only says why audit-only mode did not lower it. A record that
// names EnforceRulesRuleID already is returned unchanged, and trailed false.
// The shell engine and the tool-call surfaces (mcp.keptByEnforceRules) both
// use it.
func TrailEnforcedRecord(rules, reasons []string, why string) ([]string, []string, bool) {
	if why == "" {
		return rules, reasons, false
	}
	for _, id := range rules {
		if id == EnforceRulesRuleID {
			return rules, reasons, false
		}
	}
	return append(append([]string(nil), rules...), EnforceRulesRuleID), append(append([]string(nil), reasons...), why), true
}

// keptRecord is r, a BLOCK the keep kept for why, as audit-only mode records
// it. why "" means a self-protection rule among r's decided: the record
// already names it and is unchanged, and its provenance names that rule.
func (e *Engine) keptRecord(command string, r EvalResult, why string) EvalResult {
	if why == "" {
		r.kept.why = e.ruleKeptReason(command, r.TriggeredRules)
		return r
	}
	return keptForSelfProtection(r, why)
}

// withoutKeptLead is r's rules without the keep's lead, for a layer that
// chooses between two readings of one command by their records
// (caseFoldResult's strict-superset test). The lead says why a BLOCK stands;
// it is not a rule that fired, so it must not change which reading's record
// is returned. Counting it did: a mixed-case `rm -rf ~/.AgentShield`'s folded
// reading carries ts-struct-block-agentshield-dir-delete and its
// audit-trail node, and lost to the as-written reading's led record, which
// carries neither (TestHook_AuditOnlyKeepsSelfProtectionBlock_EndToEnd).
// Only the lead the keep put there is set aside: a rule that fired under the
// same id is compared like any other.
func withoutKeptLead(r EvalResult) []string {
	if r.kept.led && len(r.TriggeredRules) > 0 {
		return r.TriggeredRules[1:]
	}
	// The enforce_rules marker (#5302) is set aside the same way.
	if r.kept.trailed {
		for i := len(r.TriggeredRules) - 1; i >= 0; i-- {
			if r.TriggeredRules[i] == EnforceRulesRuleID {
				return append(append([]string(nil), r.TriggeredRules[:i]...), r.TriggeredRules[i+1:]...)
			}
		}
	}
	return r.TriggeredRules
}

// ruleKeptReason is the reason a BLOCK stands when the self-protection rules
// among rules are why: the ones the keep accepts on their own.
func (e *Engine) ruleKeptReason(command string, rules []string) string {
	var sp []string
	for _, id := range rules {
		if e.selfProtectionKeep == nil {
			break
		}
		if keep, why := e.selfProtectionKeep(command, []string{id}, nil); keep && why == "" {
			sp = append(sp, id)
		}
	}
	if len(sp) == 0 {
		return SelfProtectKeptReasonPrefix + "the command also matches a self-protection rule"
	}
	return SelfProtectKeptReasonPrefix + "the command also matches the self-protection rule " + strings.Join(sp, ", ")
}

// managedFactsKeptReason is the reason a managed lane's self-protection BLOCK
// (EvaluateFacts' configTouchRule mirror) stands, for a reading keptOnTie
// raises for it.
const managedFactsKeptReason = SelfProtectKeptReasonPrefix + "the command also names AgentShield's managed configuration and is not a known read (rule: " + configTouchRule + ")"

// maskedKeptReason is the reason a protected-path BLOCK decided before the
// pipeline is kept because the rest of the evaluation, m, is a kept BLOCK
// (keepsMaskedSelfProtectionBlock): why m stands. The protected-path rule on
// r's record is not why r stands.
func (e *Engine) maskedKeptReason(command string, m EvalResult) string {
	if m.kept.why != "" {
		return m.kept.why
	}
	return e.ruleKeptReason(command, m.TriggeredRules)
}
