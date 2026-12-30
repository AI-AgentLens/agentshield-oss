package mcp

import (
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// A session composite that decides AUDIT on a tools/call is put on that
// call's record (#5445). The composites run before the call is evaluated
// (HandleToolCall); one that decides BLOCK returns its block with its own
// record (#5347), but one that decides AUDIT used to print a stderr line and
// let the call go on to its own evaluation, whose record never named the
// composite: its rule, reason and taxonomy could never become a receipt.
//
// The finding is record-only, and it joins only a record that decides AUDIT
// or ALLOW as enforce mode decides it: not a BLOCK, not an audit-only record
// whose original decision was BLOCK (or REQUIRE_APPROVAL), and so never a
// record a held or kept composite BLOCK wrote. A BLOCK record stays exactly
// main's. The reason is the receipt: a BLOCK whose decider carries no
// taxonomy node (a blocked tool, the content scan, the config guard) would
// otherwise lead its taxonomy with the composite's node, and the SaaS would
// credit the composite's controls with a BLOCK it did not cause (#5507
// review, C1).
//
// It is added after the mode is applied, so no decision moves, and after the
// rules already on the record.
//
// Only the composite's own rules are carried. The composite is evaluated as a
// call to its synthetic tool with the real call's arguments, so its verdict
// can also hold rules that match those arguments under any tool name (a
// semantic network-request rule on a fetch's url, measured on the shipped
// packs), or a tool-name regex that matches the synthetic name by accident.
// compositeFinding keeps only the rules that literally name the synthetic
// tool.

// compositeAudits are the findings of the composites that decided AUDIT on
// one call, in the order they fired. It lives for one HandleToolCall: no
// state is kept between calls beyond what the trackers already keep.
type compositeAudits []MCPEvalResult

// noteCompositeAudit keeps the composite's own finding from r, its AUDIT
// verdict for the synthetic tool, for the call's record. A verdict that names
// no composite rule (the policy's default for a synthetic tool no pack
// defines, as in the open-source build) adds nothing: there is nothing to
// name, and the record is left as it was.
func (h *MessageHandler) noteCompositeAudit(a *compositeAudits, synthetic, toolName string, r MCPEvalResult) {
	f := h.Evaluator.compositeFinding(synthetic, toolName, r)
	if len(f.TriggeredRules) == 0 {
		return
	}
	*a = append(*a, f)
}

// compositeFinding is r, a composite's verdict for its synthetic tool,
// reduced to the composite's own rules: the tool rules whose tool-name
// matcher literally names the synthetic tool (namesSyntheticTool) and does
// not match the real call's tool. Each keeps its reason (paired by index, as
// the evaluator records them, else the rule's own) and its declared node.
// Sentinel, structural and semantic rules are never among them.
func (e *PolicyEvaluator) compositeFinding(synthetic, toolName string, r MCPEvalResult) MCPEvalResult {
	out := MCPEvalResult{Decision: r.Decision}
	if e == nil || e.policy == nil {
		return out
	}
	paired := len(r.Reasons) == len(r.TriggeredRules)
	for i, id := range r.TriggeredRules {
		j := slices.IndexFunc(e.policy.Rules, func(rule MCPRule) bool { return rule.ID == id })
		if j < 0 || slices.Contains(out.TriggeredRules, id) {
			continue
		}
		rule := e.policy.Rules[j]
		if !namesSyntheticTool(rule.Match, synthetic) || ruleNamesTool(rule.Match, toolName) {
			continue
		}
		out.TriggeredRules = append(out.TriggeredRules, id)
		if paired {
			out.Reasons = append(out.Reasons, r.Reasons[i])
		} else {
			out.Reasons = append(out.Reasons, rule.Reason)
		}
		if rule.Taxonomy != "" && !slices.Contains(out.TaxonomyRefs, rule.Taxonomy) {
			out.TaxonomyRefs = append(out.TaxonomyRefs, rule.Taxonomy)
		}
	}
	return out
}

// syntheticToolPrefix starts every composite's synthetic tool name.
const syntheticToolPrefix = "__mcp_"

// namesSyntheticTool reports whether m literally names synthetic: tool_name
// or an entry of tool_name_any equal to it, or a tool_name_regex whose source
// spells the synthetic namespace and matches it. An unanchored regex such as
// `(?i)approv` matches a synthetic name by accident and is not the
// composite's rule (#5507 review, C2); TestCompositeRules_NameTheirSyntheticTool_5445
// checks no shipped composite rule is lost to this.
func namesSyntheticTool(m MCPMatch, synthetic string) bool {
	if m.ToolName == synthetic || slices.Contains(m.ToolNameAny, synthetic) {
		return true
	}
	if m.ToolNameRegex != "" && strings.Contains(m.ToolNameRegex, syntheticToolPrefix) {
		re, err := cachedRegexp(m.ToolNameRegex)
		return err == nil && toolNameRegexMatches(re, synthetic)
	}
	return false
}

// ruleNamesTool reports whether m's positive tool-name matcher matches name,
// as matchRuleFold reads it. A matcher with no tool name names no tool.
func ruleNamesTool(m MCPMatch, name string) bool {
	if m.ToolName != "" && matchToolName(name, m.ToolName) {
		return true
	}
	if m.ToolNameRegex != "" {
		if re, err := cachedRegexp(m.ToolNameRegex); err == nil && toolNameRegexMatches(re, name) {
			return true
		}
	}
	for _, n := range m.ToolNameAny {
		if matchToolName(name, n) {
			return true
		}
	}
	return false
}

// takesCompositeAudits reports whether a record with r's verdict gains the
// composites' AUDIT findings: only one that decides AUDIT or ALLOW as enforce
// mode decides it, so no OriginalDecision (an audit-only downgrade of a BLOCK
// or REQUIRE_APPROVAL, including every record a held composite decided).
func takesCompositeAudits(r MCPEvalResult) bool {
	return (r.Decision == policy.DecisionAudit || r.Decision == policy.DecisionAllow) && r.OriginalDecision == ""
}

// withCompositeAudits is r with the rules, reasons and taxonomy of findings
// added to its record, when r takes them (takesCompositeAudits). Decision,
// OriginalDecision and the deciders are r's, unchanged. A rule already on the
// record is not added again, nor its reason. With nothing to add, r is
// returned as it is, so a call no composite decided records exactly as
// before (#5445).
//
// Taxonomy: the proxies' audit sink fills an entry that names rules but no
// node from those rules' declared nodes (withRuleTaxonomy, #4734). A record
// that relied on that would lose it once a composite's node is on it, so the
// record's own rules are resolved first, the way the sink resolves them, and
// the composites' nodes follow.
func (h *MessageHandler) withCompositeAudits(r MCPEvalResult, findings []MCPEvalResult) MCPEvalResult {
	if !takesCompositeAudits(r) {
		return r
	}
	var rules, reasons, nodes []string
	for _, f := range findings {
		for i, id := range f.TriggeredRules {
			if slices.Contains(r.TriggeredRules, id) || slices.Contains(rules, id) {
				continue
			}
			rules = append(rules, id)
			if i < len(f.Reasons) {
				reasons = append(reasons, f.Reasons[i])
			}
		}
		nodes = append(nodes, f.AllTaxonomyRefs()...)
	}
	if len(rules) == 0 {
		return r
	}

	if r.TaxonomyRef == "" && len(r.TaxonomyRefs) == 0 && len(r.TriggeredRules) > 0 && h.Evaluator != nil {
		r.TaxonomyRefs = h.Evaluator.RuleTaxonomyRefs(r.TriggeredRules)
	}
	r.TriggeredRules = append(slices.Clone(r.TriggeredRules), rules...)
	r.Reasons = append(slices.Clone(r.Reasons), reasons...)

	have := r.AllTaxonomyRefs()
	refs := slices.Clone(r.TaxonomyRefs)
	for _, n := range nodes {
		if n != "" && !slices.Contains(have, n) {
			have = append(have, n)
			refs = append(refs, n)
		}
	}
	r.TaxonomyRefs = refs
	return r
}
