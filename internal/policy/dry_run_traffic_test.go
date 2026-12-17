package policy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/dryrun"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// TestDryRun_RealTraffic replays the shell commands of the audit logs named by
// DRYRUN_AUDIT (comma-separated; rows whose source ends in -hook, each command
// once), the way the hook evaluates them. A measurement, not a gate: skipped
// unless DRYRUN_AUDIT is set. It prints counts and rule ids only, never a
// command: the log is the user's. DRYRUN_PRIVATE_OUT=<file> writes the raised
// commands, mode 0600, for the person running it.
//
// The layer's added time is measured exactly: EvaluateDryRun is the
// as-written evaluation followed by dryRunReadings, so the evaluation with
// the layer minus the one without is the time dryRunReadings takes on the
// as-written result (0 for a command that BLOCKs as written).
func TestDryRun_RealTraffic(t *testing.T) {
	paths := os.Getenv("DRYRUN_AUDIT")
	if paths == "" {
		t.Skip("DRYRUN_AUDIT not set")
	}
	pol, _, err := LoadPacks("../../packs", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	e.SetMode("enforce")
	type row struct{ cmd, cwd string }
	seen := map[string]bool{}
	var rows []row
	for _, p := range strings.Split(paths, ",") {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			var r struct{ Command, Source, Cwd string }
			if json.Unmarshal(sc.Bytes(), &r) != nil || r.Command == "" || !strings.HasSuffix(r.Source, "-hook") {
				continue
			}
			if seen[r.Command] {
				continue
			}
			seen[r.Command] = true
			rows = append(rows, row{r.Command, r.Cwd})
		}
		f.Close()
	}

	// Capture what each dry run found, through the seam, without running it
	// twice.
	var last dryrun.Result
	var dryTime time.Duration
	withDryRunFor(t, func(cmd, cwd string) dryrun.Result {
		t0 := time.Now()
		last = dryrun.Run(cmd, cwd)
		dryTime = time.Since(t0)
		return last
	})

	var layer, dryOnly []time.Duration
	byRule := map[string]int{}
	stops := map[string]int{}
	reach := map[string]int{}
	raised, withTexts, blockedAsWritten, ran := 0, 0, 0, 0
	var priv strings.Builder
	start := time.Now()
	for i, r := range rows {
		if i%1000 == 0 {
			t.Logf("%d/%d (%v)", i, len(rows), time.Since(start).Round(time.Second))
		}
		n := normalize.NormalizeCommand(r.cmd, r.cwd)
		off := e.EvaluateDryRun(r.cmd, n.Paths, n.Parsed, r.cwd, DryRunOff)
		on := off
		if off.Decision == DecisionBlock {
			blockedAsWritten++
			layer = append(layer, 0)
		} else {
			last, dryTime = dryrun.Result{}, 0
			t0 := time.Now()
			on = e.dryRunReadings(r.cmd, n.Paths, r.cwd, off)
			layer = append(layer, time.Since(t0))
			dryOnly = append(dryOnly, dryTime)
			ran++
			if len(last.Texts) > 0 {
				withTexts++
				for _, x := range last.Texts {
					reach[fmt.Sprint(x.Reach)]++
				}
			}
			if last.Stop != "" {
				stops[last.Stop]++
			}
		}
		if preDowngradeRank(on) < preDowngradeRank(off) {
			t.Errorf("a command decided lower with the dry run: %s -> %s", off.Decision, on.Decision)
		}
		if preDowngradeRank(on) > preDowngradeRank(off) {
			raised++
			for _, id := range on.TriggeredRules {
				byRule[id]++
			}
			fmt.Fprintf(&priv, "%s -> %s %v notes=%v\n  cmd=%.400q\n", off.Decision, on.Decision, on.TriggeredRules, on.Notes, r.cmd)
		}
	}
	pct := func(ds []time.Duration, p int) time.Duration {
		if len(ds) == 0 {
			return 0
		}
		s := append([]time.Duration(nil), ds...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		return s[(len(s)-1)*p/100].Round(time.Microsecond)
	}
	t.Logf("unique shell commands %d: BLOCK as written %d (the layer skips them), dry-run %d; with a recovered text %d (texts by reach %v); raised %d, by rule %v; stops %v",
		len(rows), blockedAsWritten, ran, withTexts, reach, raised, byRule, stops)
	t.Logf("added time per command (with minus without), all %d: p50 %v p95 %v p99 %v max %v", len(layer), pct(layer, 50), pct(layer, 95), pct(layer, 99), pct(layer, 100))
	t.Logf("of which the dry run alone, on the %d it ran on: p50 %v p95 %v p99 %v max %v", len(dryOnly), pct(dryOnly, 50), pct(dryOnly, 95), pct(dryOnly, 99), pct(dryOnly, 100))
	t.Logf("replay took %v", time.Since(start).Round(time.Second))
	if out := os.Getenv("DRYRUN_PRIVATE_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(priv.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDryRun_CorpusChanges is the dry run's effect on the shell accuracy
// corpus, evaluated as TestAccuracy evaluates it (no paths): the cases whose
// decision the layer changes, by id and classification. A measurement, not
// a gate (TestAccuracy is the gate): skipped unless DRYRUN_CORPUS is set.
func TestDryRun_CorpusChanges(t *testing.T) {
	if os.Getenv("DRYRUN_CORPUS") == "" {
		t.Skip("DRYRUN_CORPUS not set")
	}
	pol, _, err := LoadPacks("../../packs", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	pipeline.SetMode("enforce")
	changed := map[string][]string{}
	n := 0
	for _, tc := range testdata.AllTestCases() {
		if strings.TrimSpace(tc.Command) == "" {
			continue
		}
		n++
		off := pipeline.EvaluateDryRun(tc.Command, nil, nil, "", DryRunOff)
		on := pipeline.EvaluateDryRun(tc.Command, nil, nil, "", DryRunStricter)
		if preDowngradeRank(on) < preDowngradeRank(off) {
			t.Errorf("%s: lowered %s -> %s", tc.ID, off.Decision, on.Decision)
		}
		if on.Decision != off.Decision {
			changed[tc.Classification] = append(changed[tc.Classification], fmt.Sprintf("%s %s->%s", tc.ID, off.Decision, on.Decision))
		}
	}
	for _, class := range []string{"TP", "TN"} {
		sort.Strings(changed[class])
		t.Logf("%s changed: %d %v", class, len(changed[class]), changed[class])
	}
	t.Logf("%d corpus cases", n)
}
