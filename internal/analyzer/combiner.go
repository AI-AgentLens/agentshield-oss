package analyzer

// CombineStrategy determines how the combiner merges findings from all analyzers.
type CombineStrategy string

const (
	// StrategyMostRestrictive picks the highest-severity decision across all findings.
	// BLOCK > REQUIRE_APPROVAL > AUDIT > ALLOW. This is the safest default.
	StrategyMostRestrictive CombineStrategy = "most_restrictive"
)

// CombinedResult is the output of the Combiner, kept free of policy imports
// to avoid import cycles. The engine converts this to policy.EvalResult.
type CombinedResult struct {
	Decision       string
	TriggeredRules []string
	Reasons        []string
	// TaxonomyRefs holds the taxonomy node ids of the findings that produced
	// the winning decision — deduped, order-preserving, empties dropped.
	// This is the first hop of the fusion chain
	// (block -> taxonomy node -> compliance control -> attestation receipt);
	// without it the SaaS cannot resolve a runtime decision to a control.
	// Issue #3111.
	TaxonomyRefs []string
	Findings     []Finding
	// Crashed is the first analyzer that panicked (Registry.RunAll), nil when
	// none did: Decision is then the other analyzers'.
	Crashed *PanicError
}

// Combiner merges findings from all analyzers into a final CombinedResult.
//
// Strategy: most_restrictive — BLOCK wins over REQUIRE_APPROVAL wins over AUDIT
// wins over ALLOW, the order of decisionSeverity in internal/policy.
//
// Corroboration: if 2+ analyzers flag the same intent, confidence is boosted.
// Contradiction: if structural says ALLOW but regex says BLOCK, the combiner
// uses confidence + severity to resolve.
type Combiner struct {
	Strategy CombineStrategy
}

// NewCombiner creates a Combiner with the given strategy.
func NewCombiner(strategy CombineStrategy) *Combiner {
	if strategy == "" {
		strategy = StrategyMostRestrictive
	}
	return &Combiner{Strategy: strategy}
}

// Combine merges all findings into a final CombinedResult.
// The defaultDecision is used when no findings are present.
func (c *Combiner) Combine(findings []Finding, defaultDecision string) CombinedResult {
	result := CombinedResult{
		Decision:       defaultDecision,
		TriggeredRules: []string{},
		Reasons:        []string{},
		TaxonomyRefs:   []string{},
		Findings:       findings,
	}

	if len(findings) == 0 {
		return result
	}

	return c.combineMostRestrictive(findings, defaultDecision)
}

// combineMostRestrictive picks the highest-severity decision.
// Among findings with the same severity, all rule IDs and reasons are collected.
// A REQUIRE_APPROVAL also names the AUDIT findings (ADR-025, #5571): the person
// asked to approve sees why, and the record keeps their rules and nodes.
// Special case: if a structural ALLOW contradicts a regex BLOCK at lower confidence,
// the structural ALLOW wins (structural is more precise than regex).
func (c *Combiner) combineMostRestrictive(findings []Finding, defaultDecision string) CombinedResult {
	result := CombinedResult{
		Decision:       defaultDecision,
		TriggeredRules: []string{},
		Reasons:        []string{},
		TaxonomyRefs:   []string{},
		Findings:       findings,
	}

	// Check for analyzer ALLOW overrides (FP fixes).
	// A structural or semantic ALLOW with high confidence can override a regex BLOCK
	// for the same taxonomy. The finding must be tagged with "structural-override"
	// or "semantic-override".
	structuralAllows := map[string]Finding{}
	for _, f := range findings {
		if (f.AnalyzerName == "structural" || f.AnalyzerName == "semantic") &&
			f.Decision == "ALLOW" && f.Confidence >= 0.80 {
			for _, tag := range f.Tags {
				if tag == "structural-override" || tag == "semantic-override" {
					structuralAllows[f.TaxonomyRef] = f
				}
			}
		}
	}

	var bestSeverity int
	var taxRefs []string
	matched := false

	for _, f := range findings {
		if overrides(structuralAllows, f) {
			continue
		}

		sev := decisionToSeverity(f.Decision)
		if !matched || sev > bestSeverity {
			bestSeverity = sev
			result.Decision = f.Decision
			result.TriggeredRules = []string{f.RuleID}
			result.Reasons = []string{f.Reason}
			// A higher-severity finding replaces the winning set outright, so
			// the taxonomy refs collected for the losing severity go with it.
			taxRefs = nil
			if f.TaxonomyRef != "" {
				taxRefs = append(taxRefs, f.TaxonomyRef)
			}
			matched = true
		} else if sev == bestSeverity {
			result.TriggeredRules = append(result.TriggeredRules, f.RuleID)
			result.Reasons = append(result.Reasons, f.Reason)
			if f.TaxonomyRef != "" {
				taxRefs = append(taxRefs, f.TaxonomyRef)
			}
		}
	}

	if result.Decision == "REQUIRE_APPROVAL" {
		for _, f := range findings {
			if f.Decision != "AUDIT" || overrides(structuralAllows, f) {
				continue
			}
			result.TriggeredRules = append(result.TriggeredRules, f.RuleID)
			result.Reasons = append(result.Reasons, f.Reason)
			taxRefs = append(taxRefs, f.TaxonomyRef)
		}
	}

	dedupeRulesAndReasons(&result)
	result.TaxonomyRefs = NormalizeTaxonomyRefs(taxRefs)
	return result
}

// overrides reports whether a structural/semantic ALLOW override takes finding f
// out of the decision.
//
// If an override exists for f's taxonomy, that is a REGEX finding that would
// BLOCK/AUDIT on the same taxonomy.
//
// Regex only, which is what an override is for: a regex is imprecise
// about the one statement the AST analysis vouched for. Dataflow,
// stateful and guardian findings carry their own statement-level
// evidence, and the override is keyed by taxonomy, not statement,
// so suppressing them let a harmless statement anywhere in the
// command silence a destructive one: `cat /dev/zero > <disk>; dd
// if=/dev/zero of=/tmp/x count=0` went from BLOCK
// (df-block-zero-to-device) to ALLOW (#4000).
//
// A generic regex finding (no taxonomy) is taken out when any override exists:
// generic rules are imprecise; semantic/structural overrides are authoritative.
func overrides(allows map[string]Finding, f Finding) bool {
	if f.AnalyzerName != "regex" || f.Decision == "ALLOW" {
		return false
	}
	_, same := allows[f.TaxonomyRef]
	return same || (len(allows) > 0 && f.TaxonomyRef == "")
}

// NormalizeTaxonomyRefs returns xs with empty strings and duplicates removed,
// preserving first-seen order. Always returns a non-nil slice so callers can
// marshal it as `[]` rather than `null` — an explicitly empty taxonomy list
// ("this decision maps to no taxonomy node") is a different, and more useful,
// statement than a missing one ("this client cannot tell you"). Issue #3111.
func NormalizeTaxonomyRefs(xs []string) []string {
	out := make([]string, 0, len(xs))
	seen := make(map[string]bool, len(xs))
	for _, x := range xs {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}

// dedupeRulesAndReasons collapses identical (RuleID, Reason) pairs while
// preserving first-seen order. The shell pipeline's analyzers can each emit a
// finding for the same rule (regex + structural matching `rm -rf /` from the
// same RuleID, or a rule reachable via two pack files), and without dedupe
// the BLOCK output shows the same rule three or four times. Mirrors the MCP
// dedupe in internal/mcp/policy.go (issue #1628). Distinct RuleIDs and
// distinct reason wording for the same RuleID are preserved.
func dedupeRulesAndReasons(r *CombinedResult) {
	if len(r.TriggeredRules) <= 1 && len(r.Reasons) <= 1 {
		return
	}
	seen := make(map[string]bool, len(r.Reasons))
	rules := make([]string, 0, len(r.TriggeredRules))
	reasons := make([]string, 0, len(r.Reasons))
	n := len(r.Reasons)
	if len(r.TriggeredRules) < n {
		n = len(r.TriggeredRules)
	}
	for i := 0; i < n; i++ {
		key := r.TriggeredRules[i] + "\x00" + r.Reasons[i]
		if seen[key] {
			continue
		}
		seen[key] = true
		rules = append(rules, r.TriggeredRules[i])
		reasons = append(reasons, r.Reasons[i])
	}
	if len(r.TriggeredRules) > n {
		rules = append(rules, r.TriggeredRules[n:]...)
	}
	if len(r.Reasons) > n {
		reasons = append(reasons, r.Reasons[n:]...)
	}
	r.TriggeredRules = rules
	r.Reasons = reasons
}

func decisionToSeverity(d string) int {
	switch d {
	case "BLOCK":
		return 4
	case "REQUIRE_APPROVAL":
		return 3
	case "AUDIT":
		return 2
	case "ALLOW":
		return 1
	default:
		return 0
	}
}
