package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// crashOn panics when the text of a reading holds word ("" is every reading).
type crashOn struct{ word string }

func (crashOn) Name() string { return "bad" }
func (c crashOn) Analyze(ctx *analyzer.AnalysisContext) []analyzer.Finding {
	if strings.Contains(ctx.RawCommand, c.word) {
		panic("secret-text")
	}
	return nil
}

// blockOn BLOCKs a reading whose text starts with prefix.
type blockOn struct{ prefix string }

func (blockOn) Name() string { return "ok" }
func (b blockOn) Analyze(ctx *analyzer.AnalysisContext) []analyzer.Finding {
	if strings.HasPrefix(ctx.RawCommand, b.prefix) {
		return []analyzer.Finding{{AnalyzerName: "ok", RuleID: "zz-block", Decision: "BLOCK", Confidence: 1}}
	}
	return nil
}

// TestAnalyzerCrash_4334: a crash in one reading of a command does not cancel
// the readings after it. The BLOCK of any of them stands, with a note; without
// one the evaluation fails. Under crashDecides it always fails.
func TestAnalyzerCrash_4334(t *testing.T) {
	for _, c := range []struct {
		name, crashWord, command, mode string
		crashDecides                   bool
		decision                       Decision // "" when the evaluation must fail
	}{
		{"block in the first reading", "", "zztool -x", "", false, DecisionBlock},
		{"block in a later reading only", "", `zztool "-x"`, "", false, DecisionBlock},
		{"crash in the first reading only", `"-x"`, `zztool "-x"`, "", false, DecisionBlock},
		{"lowered by audit-only mode", "", `zztool "-x"`, "audit-only", false, DecisionAudit},
		{"no block", "", "other x", "", false, ""},
		{"fail_closed beside a block", "", `zztool "-x"`, "", true, ""},
		{"fail_closed, lowered by audit-only mode", "", "zztool -x", "audit-only", true, ""},
		// Only the text the dry run recovers holds the crash word; its reading
		// is the one place a panic was swallowed before.
		{"crash in recovered text, fail_closed", "zztool -x", `eval "$(printf 'zztool %s' -x)"`, "", true, ""},
		{"crash in recovered text", "zztool -x", `eval "$(printf 'zztool %s' -x)"`, "", false, DecisionBlock},
		{"crash in recovered text, no block", "zzother -x", `eval "$(printf 'zzother %s' -x)"`, "", false, DecisionAudit},
		{"control: no crash", "never", `zztool "-x"`, "", true, DecisionBlock},
	} {
		t.Run(c.name, func(t *testing.T) {
			if strings.HasPrefix(c.name, "crash in recovered text") {
				skipWhereTheDryRunDoesNotRun(t)
			}
			e, err := NewEngine(&Policy{Defaults: Defaults{Decision: DecisionAudit}})
			if err != nil {
				t.Fatal(err)
			}
			e.SetRegistry(analyzer.NewRegistry([]analyzer.Analyzer{crashOn{c.crashWord}, blockOn{"zztool -x"}}, nil))
			e.SetMode(c.mode)
			e.SetCrashDecides(c.crashDecides)
			var got EvalResult
			p := func() (p any) {
				defer func() { p = recover() }()
				got = e.Evaluate(c.command, nil)
				return nil
			}()
			if c.decision == "" {
				if crashed, ok := p.(*analyzer.PanicError); !ok || crashed.Analyzer != "bad" {
					t.Fatalf("decision %s, panic %#v; want a *PanicError of bad", got.Decision, p)
				}
				return
			}
			if p != nil || got.Decision != c.decision || (c.decision == DecisionBlock || c.mode != "") && !slices.Contains(got.TriggeredRules, "zz-block") {
				t.Fatalf("panic %v, %s by %v; want %s by zz-block", p, got.Decision, got.TriggeredRules, c.decision)
			}
			notes := 0
			for _, n := range got.Notes {
				if n.Kind == analyzer.NotePolicyDegraded {
					notes++
					if !strings.Contains(n.Detail, "bad") || strings.Contains(n.Detail, "secret-text") {
						t.Errorf("note %q; want the analyzer named and the panic not quoted", n.Detail)
					}
				}
			}
			if want := map[bool]int{true: 0, false: 1}[c.crashWord == "never"]; notes != want {
				t.Errorf("%d policy_degraded notes, want %d", notes, want)
			}
			if e.crash != nil {
				t.Error("the crash outlived its call")
			}
		})
	}
}
