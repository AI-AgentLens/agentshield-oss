package mcp

import (
	"slices"
	"sort"

	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/policy/remediation"
)

// The policy's enforce_rules on the tool-call surfaces (#5302): in audit-only
// mode a tool-call BLOCK that a listed rule decided stands, as a shell BLOCK
// does (policy/enforce_rules.go). One list for shell and tool-call rules, the
// shell policy's (policy.ToolCallInputs), applied wherever the mode is: the
// evaluator's own downgrade (applyOwnMode), ApplyModeKeepingSelfProtection
// (the hook's tool path, mcp-eval, shield-server) and the proxies'
// MessageHandler.applyToolCallMode. Self-protection is asked first, so a
// BLOCK both keep is recorded as self-protection.

// EnforceRules sets the rule ids whose BLOCK audit-only mode keeps: the shell
// policy's enforce_rules (assembly.MCPEvaluator). It replaces any earlier
// list. An id matches exactly, whoever built the finding: a pack rule, a
// sentinel, a Go check's label (protected-path, blocked-tool:<name>,
// value-limit, a scanner id). Enforce mode never reads it.
func (e *PolicyEvaluator) EnforceRules(ids []string) {
	if e == nil {
		return
	}
	e.enforce = append([]string(nil), ids...)
}

// enforcedDeciders returns the listed ids among the findings that decided
// r's BLOCK (blockDeciders), or nil when r is not a BLOCK or nothing is
// listed. A listed rule that only recorded beside another rule's BLOCK is not
// among them.
func (e *PolicyEvaluator) enforcedDeciders(r MCPEvalResult) []string {
	if e == nil || len(e.enforce) == 0 || r.Decision != policy.DecisionBlock {
		return nil
	}
	return policy.EnforcedDeciders(e.enforce, r.blockDeciders())
}

// keptByEnforceRules is r, a BLOCK the listed ids decided, as audit-only mode
// records it: still BLOCK, no OriginalDecision, the rules that decided it
// first, then any rules that only recorded beside it (leadWithDeciders), then
// policy.EnforceRulesRuleID with the line naming the listed ids (the shell's
// record, policy.TrailEnforcedRecord). The SaaS attributes an event to its
// first rule. Since #5320 every raise onto a lower record already leads with
// its deciders in enforce mode (decideAppended), so this record is enforce
// mode's plus the marker, and its taxonomy is enforce mode's.
//
// Except a listed rule that decided only in a reading a tie dropped (the
// bare name of an mcp__<server>__<tool> call, the case-folded arguments, a
// tool-name alias; tiedBlock): enforce mode's record does not name it, and
// the marker would credit the BLOCK to a rule missing from the rule list
// (#5349). It leads the kept record, with the reason it had in that reading
// and its node first, as the shell's tie leads with the listed rule another
// reading decided (#5374). Its node is the rule's declared taxonomy, else the
// one the dropped reading recorded for it alone, else none.
func (e *PolicyEvaluator) keptByEnforceRules(r MCPEvalResult, ids []string) MCPEvalResult {
	r.decidedBy = slices.Clone(r.blockDeciders())
	r.leadWithDeciders()
	r = e.ledByTiedListed(r, ids)
	r.TriggeredRules, r.Reasons, _ = policy.TrailEnforcedRecord(r.TriggeredRules, r.Reasons, policy.EnforceRulesKeptReason(ids))
	return r
}

// ledByTiedListed is r with each of ids that r's record does not name and a
// tie carried (r.tied) put first, with its reason, and its node first in the
// merged taxonomy (keptByEnforceRules, #5349). r's own rules, reasons and
// nodes follow, in their order. Any other r is returned as it is.
func (e *PolicyEvaluator) ledByTiedListed(r MCPEvalResult, ids []string) MCPEvalResult {
	if len(r.Reasons) < len(r.TriggeredRules) {
		return r
	}
	var rules, reasons, nodes []string
	for _, id := range ids {
		if slices.Contains(r.TriggeredRules, id) || slices.Contains(rules, id) {
			continue
		}
		i := slices.IndexFunc(r.tied, func(t tiedRule) bool { return t.id == id })
		if i < 0 {
			continue
		}
		rules = append(rules, id)
		reasons = append(reasons, r.tied[i].reason)
		node := r.tied[i].node
		if declared := e.RuleTaxonomyRefs([]string{id}); len(declared) > 0 {
			node = declared[0]
		}
		if node != "" && !slices.Contains(nodes, node) {
			nodes = append(nodes, node)
		}
	}
	if len(rules) == 0 {
		return r
	}
	r.TriggeredRules = append(rules, r.TriggeredRules...)
	r.Reasons = append(reasons, r.Reasons...)
	if len(nodes) > 0 {
		merged := slices.Clone(nodes)
		for _, ref := range r.AllTaxonomyRefs() {
			if !slices.Contains(merged, ref) {
				merged = append(merged, ref)
			}
		}
		// The merged view is what every consumer reads (AllTaxonomyRefs), so
		// the Go-intercept ref moves into it behind the listed rule's node, as
		// ApplyValueLimits moves it behind a cap's.
		r.TaxonomyRef, r.TaxonomyRefs = "", merged
	}
	return r
}

// leadWithDeciders puts the findings that decided r's BLOCK in front of the
// ones that only recorded: the rules in decidedBy first, each group in its
// order, and the reasons the raising source appended (after riderReasons) in
// front of the ones recorded below the BLOCK. Then nothing that only recorded
// is in front of a rule that decided, so riderRules and riderReasons are
// zero. The SaaS attributes an event to its first rule and reason, and the
// block message and the disable hint read them (#5320). Order only: the
// rules and reasons are the same ones. The taxonomy is the caller's.
func (r *MCPEvalResult) leadWithDeciders() {
	if m := r.riderReasons; m > 0 && m <= len(r.Reasons) {
		r.Reasons = append(slices.Clone(r.Reasons[m:]), r.Reasons[:m]...)
	}
	var first, rest []string
	for _, id := range r.TriggeredRules {
		if slices.Contains(r.decidedBy, id) {
			first = append(first, id)
		} else {
			rest = append(rest, id)
		}
	}
	if len(first) > 0 && len(rest) > 0 {
		r.TriggeredRules = append(first, rest...)
	}
	r.riderRules, r.riderReasons = 0, 0
}

// toolCallBlockMessage is the message a proxy's block response carries for a
// tools/call BLOCK: its first reason, except that a BLOCK the list kept shows
// the decided rule's own message and then the one line naming the enforce
// list (Gary, 2026-12-09), so the agent sees the normal block message plus
// that line, not the line alone.
func toolCallBlockMessage(r MCPEvalResult) string {
	if len(r.Reasons) == 0 {
		return "Blocked by policy"
	}
	if line, _ := remediation.EnforceListLine(r.TriggeredRules, r.Reasons); line != "" && line != r.Reasons[0] {
		return r.Reasons[0] + " — " + line
	}
	return r.Reasons[0]
}

// applyModeKeepingEnforced is applyMCPModeDowngrade with the policy's
// enforce_rules: in audit-only mode a BLOCK a listed rule decided is kept
// (keptByEnforceRules); every other decision is applyMCPModeDowngrade's.
func (e *PolicyEvaluator) applyModeKeepingEnforced(r MCPEvalResult, mode string) MCPEvalResult {
	if mode == "audit-only" {
		if ids := e.enforcedDeciders(r); len(ids) > 0 {
			return e.keptByEnforceRules(r, ids)
		}
	}
	return applyMCPModeDowngrade(r, mode)
}

// applyOwnMode is the evaluator's own mode (SetMode) applied to one of its
// verdicts. Every surface builds the evaluator in enforce mode and applies
// the mode once at the end, so this is a no-op there; it keeps an evaluator
// built in audit-only mode consistent with them.
func (e *PolicyEvaluator) applyOwnMode(r MCPEvalResult) MCPEvalResult {
	return e.applyModeKeepingEnforced(r, e.mode)
}

// blockDeciders returns the ids of the findings that decided r's BLOCK
// (decidedBy). Every place the tool-call side decides or raises a BLOCK
// records them from each finding's own decision (#5302, Codex pass on
// 022cd7a4): the rule matcher's winning rules (evaluateRules), a blocked
// tool, the customer protected-path check (foldProtectedPath), the
// value_limits pass, each proxy scanner (decideAppended), the session
// composites, and the reading tie rules (tiedBlock). nil means none was
// recorded: such a BLOCK is not kept, listed rule or not; audit-only mode
// lowers it as it did before enforce_rules existed
// (TestEveryToolCallBlockRecordsItsDeciders_5302 walks the scenario corpus).
func (r MCPEvalResult) blockDeciders() []string {
	return r.decidedBy
}

// markBlock raises r to BLOCK for the findings its caller appends next: the
// rules and reasons already on the record were recorded at a lower decision
// (riderRules, riderReasons). The caller then records which of its own
// findings decided the BLOCK (decideAppended), which moves them in front of
// the riders. Every site in the proxies' tools/call scanner chain
// (HandleToolCall) that sets BLOCK does both, and so does the value_limits
// pass (ApplyValueLimits);
// TestProxyScannerChain_RaisesBlockOnlyThroughMarkBlock_5302 fails on a
// chain site that does not.
func (r *MCPEvalResult) markBlock() {
	r.Decision = policy.DecisionBlock
	r.riderRules, r.riderReasons = len(r.TriggeredRules), len(r.Reasons)
	r.decidedBy = nil
}

// citeDecider names the rule that a deciding finding of a scanner belongs to,
// and its taxonomy node, on r (#5328). It is called between markBlock and
// decideAppended. The node goes in front of the ones already there, which
// belong to rules that only recorded, as the id does (#5320). sent is nil when
// the installed packs do not have the rule.
func (r *MCPEvalResult) citeDecider(sent *MCPRule) {
	if sent == nil {
		return
	}
	r.TriggeredRules = append(r.TriggeredRules, sent.ID)
	r.leadWithNode(sent.Taxonomy)
}

// citeFindings puts the nodes of the findings that decided a BLOCK on r, in
// front of the ones already there and in the findings' order, for a check
// whose findings have nodes of their own (contentFindingNode,
// configGuardNode). A finding without a node adds nothing.
func citeFindings[F any](r *MCPEvalResult, findings []F, node func(F) string) {
	for _, f := range slices.Backward(findings) {
		r.leadWithNode(node(f))
	}
}

// leadWithNode puts node in front of the nodes on r; "" changes nothing.
func (r *MCPEvalResult) leadWithNode(node string) {
	if node == "" || node == r.TaxonomyRef {
		return
	}
	if r.TaxonomyRef != "" {
		r.TaxonomyRefs = append([]string{r.TaxonomyRef}, r.TaxonomyRefs...)
	}
	r.TaxonomyRef = node
}

// citeRecorder is citeDecider for a finding that only records: its node goes
// behind the ones already there, also beside a BLOCK that another rule decided.
func (r *MCPEvalResult) citeRecorder(sent *MCPRule) {
	if sent == nil {
		return
	}
	r.TriggeredRules = append(r.TriggeredRules, sent.ID)
	if sent.Taxonomy != "" {
		r.TaxonomyRefs = append(slices.Clone(r.TaxonomyRefs), sent.Taxonomy)
	}
}

// decideAppended records the ids a scanner appended after markBlock as the
// BLOCK's deciders, then puts them and the scanner's reasons in front of what
// was recorded below the BLOCK (leadWithDeciders), so the record enforce mode
// uploads is credited to a rule that decided it (#5320), as the record
// audit-only mode keeps for a listed rule already was (#5302). A scanner whose
// findings are of both severities (a bare chat-template token, a symlink to a
// system directory, an AUDIT data label beside ones that block) appends only
// its deciding findings before this call and its record-only ones after it,
// so those follow the riders with their ids and reasons together.
func (r *MCPEvalResult) decideAppended() {
	var ids []string
	if r.riderRules <= len(r.TriggeredRules) {
		for _, id := range r.TriggeredRules[r.riderRules:] {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	r.decidedBy = append([]string{}, ids...)
	r.leadWithDeciders()
}

// tiedBlock is kept, the reading a tie rule returns, when dropped, the reading
// it drops, BLOCKed too: kept's deciders then also count dropped's, so a
// listed rule that decided only the dropped reading's BLOCK keeps the call's
// BLOCK, as the shell's keptOnTie does (with the listed rules alone, the
// dropped reading still BLOCKs). The record is kept's; only the deciders
// change, and only when dropped adds one. Each added decider kept's record
// does not name is carried with its reason and node (kept.tied), for
// keptByEnforceRules to name it should the list keep the BLOCK for it
// (#5349). Any other pair returns kept.
func tiedBlock(kept, dropped MCPEvalResult) MCPEvalResult {
	if !blocksOrWouldBlock(kept) || !blocksOrWouldBlock(dropped) {
		return kept
	}
	have := kept.blockDeciders()
	var add []string
	for _, id := range dropped.blockDeciders() {
		if !slices.Contains(have, id) && !slices.Contains(add, id) {
			add = append(add, id)
		}
	}
	if len(add) == 0 {
		return kept
	}
	kept.decidedBy = append(slices.Clone(have), add...)
	tied := slices.Clone(kept.tied)
	for _, id := range add {
		if slices.Contains(kept.TriggeredRules, id) || slices.ContainsFunc(tied, func(t tiedRule) bool { return t.id == id }) {
			continue
		}
		if t, ok := dropped.tiedEvidence(id); ok {
			tied = append(tied, t)
		}
	}
	kept.tied = tied
	return kept
}

// tiedEvidence is id's entry for a tie that drops r (tiedBlock): its reason
// on r's record, and its node when r's record names id alone (every merged
// ref is then id's). An id r itself carries from an earlier tie keeps that
// entry. ok is false for an id r names without a paired reason.
func (r MCPEvalResult) tiedEvidence(id string) (tiedRule, bool) {
	if i := slices.Index(r.TriggeredRules, id); i >= 0 {
		if i >= len(r.Reasons) {
			return tiedRule{}, false
		}
		t := tiedRule{id: id, reason: r.Reasons[i]}
		if refs := r.AllTaxonomyRefs(); len(r.TriggeredRules) == 1 && len(refs) > 0 {
			t.node = refs[0]
		}
		return t, true
	}
	if i := slices.IndexFunc(r.tied, func(t tiedRule) bool { return t.id == id }); i >= 0 {
		return r.tied[i], true
	}
	return tiedRule{}, false
}

// orderFindings puts a raising scanner's findings in the order the record
// lists them (#5320): the ones that decide the BLOCK first (decides; nil when
// every finding decides), then by key, the finding's argument name (and, for
// the config guard, its path). Findings with the same key keep the scanner's
// own order, which is fixed for one value (a specific secret before a generic
// one). The scanners walk the arguments map, whose order Go randomises, so
// without it the first reason and the proxies' block message could be a
// finding that only recorded, and changed from one call to the next. Order
// only: the findings are the same.
func orderFindings[F any](findings []F, decides func(F) bool, key func(F) string) {
	sort.SliceStable(findings, func(i, j int) bool {
		if decides != nil {
			if di, dj := decides(findings[i]), decides(findings[j]); di != dj {
				return di
			}
		}
		return key(findings[i]) < key(findings[j])
	})
}

// Which findings of a mixed-severity scanner decide its BLOCK (#5302): the
// rest only record. Each scanner's site in HandleToolCall appends the
// deciding ones before decideAppended and the others after it.

// chatTemplateDecides: a token with a corroborating phrase in its value
// blocks; a bare one records (scanControlTokensInValue).
func chatTemplateDecides(f ChatTemplateFinding) bool { return f.Corroborated }

// symlinkDecides: a link to a credential file blocks; one to a system
// directory records (ScanFilesystemSymlinkEscape).
func symlinkDecides(f SymlinkEscapeFinding) bool {
	return matchesAnyGlob(f.ResolvedPath, symlinkCredentialTargetPatterns)
}

// dataLabelDecides: each label decides at its own decision.
func dataLabelDecides(f DataLabelFinding) bool { return f.Decision == string(policy.DecisionBlock) }
