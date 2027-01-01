package analyzer

import (
	"slices"
	"strings"
)

// ActionRules is a pipeline's `action:` rules on their own, for the reading of
// the arguments a command computes (policy.Engine, ADR-047). No other stage
// and no other kind of rule is asked.
type ActionRules struct {
	structural *StructuralAnalyzer
	combiner   *Combiner
}

// ActionRules returns r's action rules, or nil when it has none.
func (r *Registry) ActionRules() *ActionRules {
	if r == nil {
		return nil
	}
	for _, a := range r.analyzers {
		if s, ok := a.(*StructuralAnalyzer); ok && len(s.actionRules) > 0 {
			return &ActionRules{structural: s, combiner: r.combiner}
		}
	}
	return nil
}

// MayName reports whether text holds the name of a program some action rule
// is about. A rule that names none may be about any, or, when it is about the
// file a command writes (redirects_to), about any text with a redirect.
func (a *ActionRules) MayName(text string) bool {
	text = strings.ToLower(text)
	return slices.ContainsFunc(a.structural.actionRules, func(blocks ActionRule) bool {
		return slices.ContainsFunc(blocks, func(b StructuralRule) bool {
			if len(b.Executable) == 0 {
				return len(b.RedirectsTo) == 0 || strings.Contains(text, ">")
			}
			return slices.ContainsFunc(b.Executable, func(name string) bool {
				return strings.Contains(text, strings.ToLower(name))
			})
		})
	})
}

// Decide asks the action rules about command, one command taken out of a line,
// whose home folder is homeDir. ok is false when none matches.
//
// Every match counts at once: a name that waits for a further reading
// (Finding.waits) has none after this one.
func (a *ActionRules) Decide(command, homeDir, defaultDecision string) (result CombinedResult, ok bool) {
	ctx := &AnalysisContext{RawCommand: command, Home: homeDir, ResolveProgramPaths: true}
	ctx.Parsed = a.structural.Parse(command)
	pv := ctx.restrictView()
	findings := a.structural.actionFindings(ctx.Parsed, pv, readsTwoWays(ctx.Parsed), pv != nil && readsTwoWays(pv), newHomeSpelling(homeDir), "", true)
	if len(findings) == 0 {
		return result, false
	}
	return a.combiner.Combine(findings, defaultDecision), true
}
