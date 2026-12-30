package analyzer

import "github.com/AI-AgentLens/agentshield/internal/abandon"

// Registry is an ordered collection of analyzers that runs them in sequence,
// threading the AnalysisContext through each layer. Each analyzer enriches
// the context and produces findings. The Combiner merges all findings into
// a final CombinedResult.
type Registry struct {
	analyzers []Analyzer
	combiner  *Combiner
	// trustedSource lowers the download-and-run family's findings for a
	// command that downloads only from trusted hosts (#4317). nil lowers
	// nothing.
	trustedSource *TrustedSource
}

// SetTrustedSource attaches the trusted-download lowering (#4317).
func (r *Registry) SetTrustedSource(t *TrustedSource) {
	r.trustedSource = t
}

// WithoutTrustedSource is r with the trusted-download lowering off: the same
// analyzers and combiner, and every finding combined as it was produced. r
// itself when it lowers nothing.
func (r *Registry) WithoutTrustedSource() *Registry {
	if r == nil || r.trustedSource == nil {
		return r
	}
	c := *r
	c.trustedSource = nil
	return &c
}

// WithoutSelfMgmt is r with is_self_mgmt withheld in every analyzer that reads
// intent labels; the rest, and their compiled rules, are shared. nil is nil.
func (r *Registry) WithoutSelfMgmt() *Registry {
	if r == nil {
		return nil
	}
	c := *r
	c.analyzers = make([]Analyzer, len(r.analyzers))
	for i, a := range r.analyzers {
		switch a := a.(type) {
		case *IntentClassifier:
			c.analyzers[i] = a.WithoutSelfMgmt()
		case *RegexAnalyzer:
			cp := *a
			cp.classifier = a.classifier.WithoutSelfMgmt()
			c.analyzers[i] = &cp
		case *SemanticAnalyzer:
			cp := *a
			cp.classifier = a.classifier.WithoutSelfMgmt()
			c.analyzers[i] = &cp
		default:
			c.analyzers[i] = a
		}
	}
	return &c
}

// NewRegistry creates an analyzer registry with the given analyzers and combiner.
// Analyzers are executed in the order provided.
func NewRegistry(analyzers []Analyzer, combiner *Combiner) *Registry {
	if combiner == nil {
		combiner = NewCombiner(StrategyMostRestrictive)
	}
	return &Registry{
		analyzers: analyzers,
		combiner:  combiner,
	}
}

// RunAll executes all registered analyzers in order, collects findings,
// and returns the combined result. The defaultDecision is a string (e.g., "AUDIT")
// to avoid importing the policy package.
func (r *Registry) RunAll(ctx *AnalysisContext, defaultDecision string) CombinedResult {
	var allFindings []Finding

	for _, a := range r.analyzers {
		// An evaluation the hook's watchdog has already answered stops here
		// (#4785); otherwise this returns at once.
		abandon.Checkpoint()
		findings := a.Analyze(ctx)
		allFindings = append(allFindings, findings...)
	}

	// #4317: before the findings are combined, the download-and-run family's
	// own findings are lowered when the command only downloads from trusted
	// hosts. Every other finding is untouched.
	allFindings = r.trustedSource.Lower(ctx, allFindings)

	allFindings = settleWaiting(r.combiner, allFindings, defaultDecision)

	return r.combiner.Combine(allFindings, defaultDecision)
}

// Analyzers returns the list of registered analyzers (for inspection/testing).
func (r *Registry) Analyzers() []Analyzer {
	return r.analyzers
}
