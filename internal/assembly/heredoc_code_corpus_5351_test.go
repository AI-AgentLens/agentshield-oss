package assembly

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5351 over the shell corpus (testdata.AllTestCases), on the shipped packs,
// through the engine every surface builds, with normalize's argv paths as the
// hook, `check` and shield-server pass them (the accuracy runner passes
// none). For every row the built-in protected-path check decides on its own,
// a harmless statement with a heredoc or here-string marker in front of it
// must leave the row deciding as it does alone: the same decision, and the
// protected-path rule on the record.
//
// On main (2026-12-21, 210 path-decided rows) the shapes marked failsOnMain
// kept the protected-path rule on 34 of 210 (here-string) and 24 of 203
// (marker line): the fallback tokenizer took everything after the marker for
// heredoc data. The next-line shapes kept it on 197 of 210: main's tokenizer
// reads those rows, quote-blind. All keep it on every row now.

// hc5351Prefix is a harmless statement put in front of a row. singleLine
// is true when a row's later lines would be heredoc data under the prefix;
// such shapes take single-line rows only.
type hc5351Prefix struct {
	name        string
	head, tail  string
	failsOnMain bool
	singleLine  bool
}

func hc5351Prefixes() []hc5351Prefix {
	m := "<" + "<" // assembled, so the hook reading this file sees no marker
	return []hc5351Prefix{
		{name: "here-string ;", head: "cat " + m + "< x; ", failsOnMain: true},
		{name: "here-string &&", head: "cat " + m + "< x && ", failsOnMain: true},
		{name: "here-string, quoted word", head: "cat " + m + "< 'a b'; ", failsOnMain: true},
		{name: "heredoc, row on the marker line", head: "cat " + m + "EOF; ", tail: "\nhello\nEOF", failsOnMain: true, singleLine: true},
		{name: "quoted end word, row on the marker line", head: "cat " + m + "'EOF' && ", tail: "\nhello\nEOF", failsOnMain: true, singleLine: true},
		{name: "<<- end word, row on the marker line", head: "cat " + m + "-EOF; ", tail: "\n\thello\n\tEOF", failsOnMain: true, singleLine: true},
		{name: "heredoc with body and end line, row on the next line", head: "cat " + m + "EOF\nhello\nEOF\n"},
		{name: "<<- tab-indented end word, row on the next line", head: "cat " + m + "-EOF\n\thello\n\tEOF\n"},
		{name: "quoted end word, row on the next line", head: "cat " + m + "'EOF'\nhello\nEOF\n"},
	}
}

func hc5351Eval(e *policy.Engine, cmd, home string) policy.EvalResult {
	n := normalize.NormalizeCommand(cmd, home)
	return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, home)
}

func TestHeredocPrefixKeepsTheRowsProtectedPath_CorpusParity_5351(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus sweep")
	}
	clearCIEnv(t)
	home := t.TempDir()
	testhome.Set(t, home)
	engine := er5302CorpusEngine(t, "enforce", nil)

	var rows []string
	for _, tc := range testdata.AllTestCases() {
		c := tc.Command
		if strings.TrimSpace(c) == "" || strings.HasPrefix(strings.TrimLeft(c, " \t"), "#") {
			continue
		}
		rows = append(rows, c)
	}
	alone := make([]policy.EvalResult, len(rows))
	rb5329Sweep(len(rows), func(i int) { alone[i] = hc5351Eval(engine, rows[i], home) })

	var decided []int
	for i := range rows {
		if rb5329PathDecided(alone[i]) {
			decided = append(decided, i)
		}
	}
	for _, p := range hc5351Prefixes() {
		var idx []int
		for _, i := range decided {
			if p.singleLine && strings.Contains(rows[i], "\n") {
				continue
			}
			idx = append(idx, i)
		}
		got := make([]policy.EvalResult, len(idx))
		rb5329Sweep(len(idx), func(k int) { got[k] = hc5351Eval(engine, p.head+rows[idx[k]]+p.tail, home) })
		same := 0
		for k, i := range idx {
			want := alone[i]
			if got[k].Decision != want.Decision || !slices.Contains(got[k].TriggeredRules, policy.ProtectedPathRuleID) {
				t.Errorf("%s: %q decided %s %v; alone %s %v", p.name, p.head+rows[i]+p.tail, got[k].Decision, got[k].TriggeredRules, want.Decision, want.TriggeredRules)
				continue
			}
			same++
		}
		t.Logf("%s: %d of %d rows decide as alone", p.name, same, len(idx))
		// Floors, measured 2026-12-21 (see the PR): a vacuous sweep must not pass.
		if len(idx) < 100 {
			t.Fatalf("%s: only %d path-decided rows; the sweep is vacuous", p.name, len(idx))
		}
	}
	if len(rows) < 5000 || len(decided) < 150 {
		t.Fatalf("%d rows, %d decided by the path check; the sweep is vacuous", len(rows), len(decided))
	}
}
