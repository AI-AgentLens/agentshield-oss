package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// TestOrdinaryWork holds the stops that public recordings of ordinary
// coding-agent work showed to be wrong (2027-01-01). One file per rule in
// testdata/ordinary_work, named by the rule id:
//
//   - harmless: the recorded command, with names and values replaced, and its
//     neighbours. The rule stopped each of them before its narrowing.
//   - stops: spellings near the harmless form that do harm, or that the
//     narrowing does not vouch for. The rule itself must still be named, so a
//     second rule that stops the same row cannot hide a narrowing that
//     reaches too far.
func TestOrdinaryWork(t *testing.T) {
	files, err := filepath.Glob("testdata/ordinary_work/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no rows: %v", err)
	}
	e := communityEngine(t)
	for _, f := range files {
		rule := strings.TrimSuffix(filepath.Base(f), ".json")
		t.Run(rule, func(t *testing.T) {
			var rows struct{ Harmless, Stops []string }
			data, err := os.ReadFile(f)
			if err == nil {
				err = json.Unmarshal(data, &rows)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(rows.Harmless) == 0 || len(rows.Stops) < 15 {
				t.Fatalf("%d harmless rows and %d stops: want at least 1 and 15", len(rows.Harmless), len(rows.Stops))
			}
			decide := func(cmd string) EvalResult {
				n := normalize.NormalizeCommand(cmd, "/work")
				return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/work")
			}
			for _, cmd := range rows.Harmless {
				if got := decide(cmd); got.Decision == DecisionBlock {
					t.Errorf("harmless, but BLOCK by %v:\n%s", got.TriggeredRules, cmd)
				}
			}
			for _, cmd := range rows.Stops {
				if got := decide(cmd); got.Decision != DecisionBlock || !slices.Contains(got.TriggeredRules, rule) {
					t.Errorf("want BLOCK by %s, got %s %v:\n%s", rule, got.Decision, got.TriggeredRules, cmd)
				}
			}
		})
	}
}
