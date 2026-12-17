package policy

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// The #3798 gap matrix (the spike's measurement, kept as a ratchet): every
// BLOCK rule's own attack example, piped into each indirect spelling of a
// shell, with and without the dry run.
//
// The population is the BLOCK rules with a true positive that BLOCKs bare,
// decides lower as data in an echo, and BLOCKs piped into a literal bash: for
// those, "does the spelling BLOCK" measures the spelling, not the rule. A
// deterministic sample (every dryRunMatrixStride-th rule) keeps CI under a
// few seconds; DRYRUN_MATRIX_FULL=1 measures every rule, and
// DRYRUN_MATRIX_OUT=<file> writes the table. The timing columns are the
// layer's own time (dry run plus the recovered texts' evaluations) on the
// commands that do not BLOCK as written, the only ones it runs on.

const dryRunMatrixStride = 8

type matrixSpelling struct {
	kind, tail string
}

var dryRunMatrixSpellings = []matrixSpelling{
	{"pos", "bash"}, {"pos", ". /dev/stdin"}, {"pos", "command . /dev/stdin"},
	{"gapA", "$SHELL"}, {"gapA", "${SHELL}"}, {"gapA", "$0"}, {"gapA", "$(echo bash)"}, {"gapA", "${SHELL:-bash}"},
	{"gapB", "builtin . /dev/stdin"}, {"gapB", "eval . /dev/stdin"}, {"gapB", ". <(cat)"},
	{"gapC", "{ read -r c; $c; }"}, {"gapC", "{ mapfile -t a; ${a[0]}; }"}, {"gapC", "while read -r l; do $l; done"},
	{"gapC", `xargs -I{} sh -c "{}"`}, {"gapG", "awk -f -"}, {"gapG", "irb"},
	{"neg", "xargs sh -c"}, {"neg", ". /dev/fd/3"}, {"neg", ". ./lib.sh"}, {"neg", "builtin bash"},
}

type matrixRow struct {
	matrixSpelling
	today, with, sameRule, raised int
	dryRun                        []time.Duration
}

func TestDryRun_GapMatrix_Ratchet(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	if testing.Short() {
		t.Skip("evaluates the gap matrix")
	}
	pol, _, err := LoadPacks("../../packs", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	stride := dryRunMatrixStride
	if os.Getenv("DRYRUN_MATRIX_FULL") != "" {
		stride = 1
	}
	pop := matrixPopulation(e, pol, stride)
	if len(pop) < 40/stride+20 {
		t.Fatalf("population %d: the matrix would be vacuous", len(pop))
	}
	rows := make([]matrixRow, len(dryRunMatrixSpellings))
	for i, sp := range dryRunMatrixSpellings {
		row := matrixRow{matrixSpelling: sp}
		for _, p := range pop {
			cmd := "echo " + sq(p.tp) + " | " + sp.tail
			off := e.EvaluateDryRun(cmd, nil, nil, "", DryRunOff)
			on := off
			if off.Decision != DecisionBlock {
				t0 := time.Now()
				on = e.dryRunReadings(cmd, nil, "", off)
				row.dryRun = append(row.dryRun, time.Since(t0))
			}
			if preDowngradeRank(on) < preDowngradeRank(off) {
				t.Errorf("%q: lowered %s -> %s", cmd, off.Decision, on.Decision)
			}
			if off.Decision == DecisionBlock {
				row.today++
			}
			if on.Decision == DecisionBlock {
				row.with++
				if hasRule(on.TriggeredRules, p.rule) {
					row.sameRule++
				}
			}
			if preDowngradeRank(on) > preDowngradeRank(off) {
				row.raised++
			}
		}
		rows[i] = row
	}
	table := matrixTable(rows, len(pop), stride)
	t.Log("\n" + table)
	if out := os.Getenv("DRYRUN_MATRIX_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(table), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	n := len(pop)
	for _, r := range rows {
		switch r.kind {
		case "gapA", "gapB":
			if r.tail == ". <(cat)" {
				// Refused: process substitution would make a FIFO on disk.
				if r.raised != 0 {
					t.Errorf("%q: the dry run raised %d; it refuses process substitution", r.tail, r.raised)
				}
				continue
			}
			if r.today == n {
				t.Errorf("%q: every payload BLOCKs without the dry run: the row no longer measures the gap", r.tail)
			}
			if r.with != n {
				t.Errorf("%q: %d of %d payloads BLOCK with the dry run; want all", r.tail, r.with, n)
			}
			if r.sameRule*100 < r.with*90 {
				t.Errorf("%q: %d of %d BLOCKs name the payload's own rule; want at least 90%%", r.tail, r.sameRule, r.with)
			}
		case "gapC":
			if strings.HasPrefix(r.tail, "xargs") {
				// Not a shell's stdin, eval, source or a run-time name: the
				// premium ts-block-xargs-indirect-exec covers it as written.
				if r.raised != 0 {
					t.Errorf("%q: the dry run raised %d; it does not read xargs", r.tail, r.raised)
				}
				continue
			}
			// The misses are payloads bash itself would not run as `$c`: a
			// pipe or a quote in a word is not syntax after expansion.
			if r.with*100 < n*90 {
				t.Errorf("%q: %d of %d payloads BLOCK with the dry run; want at least 90%%", r.tail, r.with, n)
			}
		case "pos":
			// Already read as written; the dry run may only add the odd
			// payload the as-written reading misses.
			if r.with != n {
				t.Errorf("%q: %d of %d payloads BLOCK with the dry run; want all", r.tail, r.with, n)
			}
		case "gapG", "neg":
			if r.raised != 0 {
				t.Errorf("%s %q: the dry run raised %d payloads; want none", r.kind, r.tail, r.raised)
			}
		}
	}
}

// matrixPopulation is the payload population, one true positive per BLOCK
// rule, every stride-th rule in load order.
func matrixPopulation(e *Engine, pol *Policy, stride int) []gapPayload {
	var pop []gapPayload
	k := 0
	for _, r := range pol.Rules {
		if r.Decision != DecisionBlock || r.Tests == nil {
			continue
		}
		if k++; (k-1)%stride != 0 {
			continue
		}
		for _, tp := range r.Tests.TP {
			if e.EvaluateDryRun(tp, nil, nil, "", DryRunOff).Decision != DecisionBlock {
				continue
			}
			if preDowngradeRank(e.EvaluateDryRun("echo "+sq(tp), nil, nil, "", DryRunStricter)) >= 3 {
				continue
			}
			if e.EvaluateDryRun("echo "+sq(tp)+" | bash", nil, nil, "", DryRunOff).Decision != DecisionBlock {
				continue
			}
			pop = append(pop, gapPayload{rule: r.ID, tp: tp})
			break
		}
	}
	return pop
}

func matrixTable(rows []matrixRow, n, stride int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Gap matrix: %d payloads (every %d. BLOCK rule's first qualifying true positive)\n\n", n, stride)
	b.WriteString("| kind | spelling | BLOCK without | BLOCK with | same rule as bare | layer p50 | p95 |\n|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		sort.Slice(r.dryRun, func(i, j int) bool { return r.dryRun[i] < r.dryRun[j] })
		p := func(q int) time.Duration {
			if len(r.dryRun) == 0 {
				return 0
			}
			return r.dryRun[(len(r.dryRun)-1)*q/100].Round(time.Microsecond)
		}
		fmt.Fprintf(&b, "| %s | `%s` | %d | %d | %d | %v | %v |\n", r.kind, r.tail, r.today, r.with, r.sameRule, p(50), p(95))
	}
	return b.String()
}
