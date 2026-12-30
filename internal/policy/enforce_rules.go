package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"gopkg.in/yaml.v3"
)

// RuleIDList is enforce_rules' type: a list of rule ids whose YAML decoding
// never fails (#5302, Codex pass on 022cd7a4). A policy file that fails to
// load sends every surface to its fail-safe path, in enforce mode too, so a
// typo in this optional setting would suspend unrelated enforcement; main
// loads the same file, the key being unknown there. As OptInSwitch does for
// network.enforce_allowlist: a list of strings is the list, a bare string a
// one-element list, and any other shape (a mapping, a number, a boolean, a
// nested list, a non-string item) an empty list, which Load reports through
// ConfigWarnings. It is a []string everywhere else.
type RuleIDList []string

// UnmarshalYAML decodes n as ruleIDsFromNode reads it, and never fails.
func (l *RuleIDList) UnmarshalYAML(n *yaml.Node) error {
	ids, _ := ruleIDsFromNode(n)
	*l = ids
	return nil
}

// ruleIDsFromNode reads a rule-id list from n: its ids, and whether n had a
// shape that means one (a list of strings, a string, or null).
func ruleIDsFromNode(n *yaml.Node) ([]string, bool) {
	switch n.Kind {
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, false
		}
		return ruleIDsFromNode(n.Alias)
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str":
			return []string{n.Value}, true
		case "!!null":
			return nil, true
		}
		return nil, false
	case yaml.SequenceNode:
		if n.ShortTag() != "!!seq" {
			return nil, false // a list tagged as something else
		}
		ids := make([]string, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind == yaml.AliasNode && c.Alias != nil {
				c = c.Alias
			}
			if c.Kind != yaml.ScalarNode || c.ShortTag() != "!!str" {
				return nil, false
			}
			ids = append(ids, c.Value)
		}
		return ids, true
	}
	return nil, false
}

// UnmarshalYAML decodes a policy with its enforce_rules value taken out of
// the mapping first and read by hand (ruleIDsFromNode), so no content of that
// one key, whatever its kind or tag, can fail the policy load (#5302, Codex
// pass 2: yaml.v3 skips a field's own decoder for a !!null-tagged node and
// then decodes by kind, so `!!null {typo: true}` was a type error). A value
// that is not a rule-id list loads as an empty list and sets
// enforceRulesProblem for ConfigWarnings. Every other key decodes exactly as
// before.
func (p *Policy) UnmarshalYAML(n *yaml.Node) error {
	type plain Policy
	if n.Kind != yaml.MappingNode {
		return n.Decode((*plain)(p))
	}
	rest := *n
	rest.Content = nil
	var raw *yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == "enforce_rules" {
			raw = n.Content[i+1]
			continue
		}
		rest.Content = append(rest.Content, n.Content[i], n.Content[i+1])
	}
	if err := rest.Decode((*plain)(p)); err != nil {
		return err
	}
	p.EnforceRules, p.enforceRulesProblem = nil, ""
	if raw == nil {
		return nil
	}
	ids, ok := ruleIDsFromNode(raw)
	p.EnforceRules = ids
	if !ok {
		p.enforceRulesProblem = enforceRulesShape(raw)
	}
	return nil
}

// enforceRulesShape describes an enforce_rules value that is not a rule-id
// list, for ConfigWarnings.
func enforceRulesShape(n *yaml.Node) string {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return fmt.Sprintf("%q (a %s)", n.Value, strings.TrimPrefix(n.ShortTag(), "!!"))
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a list that is not a list of rule ids"
	}
	return "not a rule-id list"
}

// The policy's enforce_rules (#5302): rules whose BLOCK audit-only mode keeps.
//
// Audit-only mode lowers every BLOCK to AUDIT except the ones the
// self-protection keep accepts. A customer who starts in audit-only switches
// enforcement on rule by rule by listing ids here. A BLOCK stands when it
// would stand with the listed rules alone: at least one finding that decided
// the BLOCK carries a listed id. A listed rule that only recorded (AUDIT)
// beside another rule's BLOCK keeps nothing: the keep reads the findings that
// decided (EvalResult.deciders, recorded where each BLOCK is decided or
// raised), not the record, which a raise onto an AUDIT record leaves holding
// the rules that only recorded (the substitution post-pass, the carrier-body
// raise, the Unicode fold; #5302 Opus pass on a4c644d6).
//
// It only ever keeps a BLOCK enforce mode makes. Enforce mode reads nothing
// here, and with no list no decision changes anywhere.

// EnforceRulesRuleID is the marker a BLOCK the policy's enforce_rules kept
// ends its record with, after the rules that decided it, whose own ids,
// reasons and taxonomy stay first (TrailEnforcedRecord): the SaaS attributes
// an event to its first rule, and here a real rule decided and states its
// own reason (unlike the self-protection lead, #5089). It contributes no
// taxonomy node and names no rule a pack defines; remediation reads it to
// give the unenforce hint, and the hook's "Rule:" line leaves it out.
const EnforceRulesRuleID = "policy-enforce-rules"

// EnforceRulesKeptReason is the reason for a BLOCK kept because the listed
// ids decided it: the one line a blocked user sees beside the rule's own
// block message. It names the rule and the list and says nothing about modes
// (Gary, 2026-12-09). internal/policy/remediation reads the ids back out of
// it for the block hint (`agentshield rule unenforce <id>`);
// TestEnforcedRulesFromReason_MatchesPolicy keeps the two in step.
func EnforceRulesKeptReason(ids []string) string {
	if len(ids) == 1 {
		return "Rule " + ids[0] + " is on the enforce list (enforce_rules in the policy file)."
	}
	return "Rules " + strings.Join(ids, ", ") + " are on the enforce list (enforce_rules in the policy file)."
}

// EnforcedDeciders returns the ids in decided that list names, exactly as
// written, in decided's order and without repeats. decided must be the ids
// of the findings that decided the BLOCK, and nothing else: a record that
// carries a rule which only recorded makes that rule count.
func EnforcedDeciders(list, decided []string) []string {
	if len(list) == 0 || len(decided) == 0 {
		return nil
	}
	var out []string
	for _, id := range decided {
		if id == "" || id == EnforceRulesRuleID {
			continue
		}
		if slices.Contains(list, id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// enforcedDeciders is EnforcedDeciders for r in this engine: the listed ids
// among the findings that decided r's BLOCK (EvalResult.deciders), in
// audit-only mode; nil otherwise. Not TriggeredRules: a BLOCK raised onto a
// lower record (the substitution post-pass, the carrier-body raise, the
// Unicode fold) keeps the rules that only recorded on it.
//
// A BLOCK with no deciders recorded (a raise site that does not call
// blockDecidedBy) is not kept: audit-only mode lowers it, as it did before
// enforce_rules existed. That errs toward main's behaviour, never toward a
// BLOCK by association; TestEveryBlockRecordsItsDeciders_5302 fails on such a
// path.
func (e *Engine) enforcedDeciders(r EvalResult) []string {
	if e.mode != "audit-only" || r.Decision != DecisionBlock || e.policy == nil {
		return nil
	}
	return EnforcedDeciders(e.policy.EnforceRules, r.deciders)
}

// keptByEnforceRules is r, a BLOCK the listed ids decided, as audit-only mode
// records it: still BLOCK, no OriginalDecision, the rules and reasons that
// fired, then EnforceRulesRuleID with the line naming the listed ids.
func keptByEnforceRules(r EvalResult, ids []string) EvalResult {
	return keptUnder(r, keptFor{why: EnforceRulesKeptReason(ids), by: EnforceRulesRuleID, ids: listedIDs(ids)})
}

// applyMode applies the engine's mode to r, a result no self-protection keep
// kept: in audit-only mode a BLOCK a listed rule decided stands
// (keptByEnforceRules), and every other decision goes through
// applyModeDowngrade. In enforce mode r is returned as it is.
func (e *Engine) applyMode(r EvalResult) EvalResult {
	if ids := e.enforcedDeciders(r); len(ids) > 0 {
		return keptByEnforceRules(r, ids)
	}
	return applyModeDowngrade(r, e.mode)
}

// enforceRulesWarnings reports enforce_rules entries that keep nothing,
// through ConfigWarnings. Three kinds:
//
//   - an id disable_rules also lists: the rule never fires, so it never
//     decides a BLOCK;
//   - an id whose loaded rules only record or ask: there is no BLOCK to keep.
//     A release can move a listed rule from BLOCK to AUDIT (ADR-021), and the
//     list then stops doing what its owner thinks it does;
//   - an id this policy can check and has no rule for. The shell policy knows
//     its own rules (the policy file, the embedded and disk shell packs). An
//     id is checked when its first dash-separated word is the first word of
//     one of those rules' ids (ts, sec, sc, ne, ps, ... in the shipped packs):
//     a typo in a pack rule's id, or a premium id on an install without the
//     premium packs. Every other id is not checked and never warned about:
//     tool-call rules (mcp-*; their policy is not loaded with the shell
//     policy) and findings built in Go (guardian-*, unicode-*, sem-*, st-*,
//     sf-*, df-*, dl-*, protected-path, ...), which no pack declares. The one
//     Go-built id inside a pack namespace, the egress allowlist's
//     ne-block-unlisted-destination, is not checked either.
func enforceRulesWarnings(p *Policy) []string {
	if p.enforceRulesProblem != "" {
		return []string{fmt.Sprintf("enforce_rules is %s, not a list of rule ids — it is ignored: audit-only mode enforces no rule by it", p.enforceRulesProblem)}
	}
	if len(p.EnforceRules) == 0 {
		return nil
	}
	known := make(map[string]bool, len(p.Rules))
	blocks := map[string]bool{}
	families := map[string]bool{}
	for _, r := range p.Rules {
		known[r.ID] = true
		if r.Decision == DecisionBlock {
			blocks[r.ID] = true
		}
		if f, _, ok := strings.Cut(r.ID, "-"); ok && f != "" {
			families[f] = true
		}
	}
	var out []string
	for _, id := range p.EnforceRules {
		switch {
		case id == "":
			out = append(out, "enforce_rules has an empty entry — it keeps nothing")
		case p.IsRuleDisabled(id):
			out = append(out, fmt.Sprintf("enforce_rules lists %q, which disable_rules switches off — it never fires, so audit-only mode keeps nothing for it", id))
		case known[id] && !blocks[id]:
			out = append(out, fmt.Sprintf("enforce_rules lists %q, which never blocks (its decision is not BLOCK) — there is no BLOCK for audit-only mode to keep", id))
		case known[id] || id == analyzer.EgressAllowlistRuleID:
		default:
			if f, _, ok := strings.Cut(id, "-"); ok && families[f] {
				out = append(out, fmt.Sprintf("enforce_rules lists %q, but no loaded shell rule has that id — it keeps nothing (check the spelling, or whether its pack is installed)", id))
			}
		}
	}
	return out
}
