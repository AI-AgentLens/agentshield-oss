package analyzer

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

type stubAnalyzer struct {
	name     string
	findings []Finding
	panics   any
}

func (s stubAnalyzer) Name() string { return s.name }
func (s stubAnalyzer) Analyze(*AnalysisContext) []Finding {
	if s.panics != nil {
		panic(s.panics)
	}
	return s.findings
}

// TestRunAll_AnalyzerPanic_4334: a crashed analyzer never hides what the
// others find, on either side of it, and RunAll names the first one.
func TestRunAll_AnalyzerPanic_4334(t *testing.T) {
	ok := func(d string) stubAnalyzer {
		return stubAnalyzer{name: "ok", findings: []Finding{{AnalyzerName: "ok", RuleID: "r-" + d, Decision: d, Confidence: 1}}}
	}
	crash := func(name string) stubAnalyzer { return stubAnalyzer{name: name, panics: "x"} }
	for _, c := range []struct {
		name      string
		analyzers []Analyzer
		decision  string
		crashed   string
	}{
		{"block before the crash", []Analyzer{ok("BLOCK"), crash("bad")}, "BLOCK", "bad"},
		{"block after the crash", []Analyzer{crash("bad"), ok("BLOCK")}, "BLOCK", "bad"},
		{"allow beside the crash", []Analyzer{crash("bad"), ok("ALLOW")}, "ALLOW", "bad"},
		{"nothing beside the crash", []Analyzer{crash("bad")}, "AUDIT", "bad"},
		{"two crashes name the first", []Analyzer{crash("bad"), crash("worse")}, "AUDIT", "bad"},
		{"control: no crash", []Analyzer{ok("BLOCK")}, "BLOCK", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := &AnalysisContext{RawCommand: "x"}
			got := NewRegistry(c.analyzers, nil).RunAll(ctx, "AUDIT")
			name := ""
			if got.Crashed != nil {
				name = got.Crashed.Analyzer
			}
			if got.Decision != c.decision || name != c.crashed || len(ctx.Notes) != 0 {
				t.Fatalf("decision %s, crashed %q, notes %v; want %s, %q, none", got.Decision, name, ctx.Notes, c.decision, c.crashed)
			}
		})
	}
}

// TestRunAll_ChainBoundPassesThrough_4334: the chain bound's panic is an
// answer (a managed host BLOCKs on it), so another analyzer's result never
// replaces it.
func TestRunAll_ChainBoundPassesThrough_4334(t *testing.T) {
	err := shellparse.GuardChainBound("x", func() {
		NewRegistry([]Analyzer{
			stubAnalyzer{name: "bound", panics: &shellparse.ChainTooLongError{Operators: 9, Derived: true}},
			stubAnalyzer{name: "ok", findings: []Finding{{RuleID: "r", Decision: "BLOCK"}}},
		}, nil).RunAll(&AnalysisContext{RawCommand: "x"}, "AUDIT")
	})
	if err == nil || err.Operators != 9 {
		t.Fatalf("GuardChainBound = %v; want the bound's error", err)
	}
}
