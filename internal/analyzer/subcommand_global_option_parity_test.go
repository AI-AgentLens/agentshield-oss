package analyzer_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// globalOptionProgramRe finds the program word of a single-line command: the
// first word, or the word after a leading `sudo`, followed by a blank.
var globalOptionProgramRe = regexp.MustCompile(`^(\s*(?:sudo\s+)?)([A-Za-z0-9][A-Za-z0-9._+-]*)\s`)

// globalOptionProbe returns cmd with one value-taking global option of its
// program inserted right after the program word, and the option used, or ""
// when cmd's program has no entry in the #5297 table. next rotates through
// the program's options so the sweep reaches every entry without paying the
// full cross product.
func globalOptionProbe(cmd string, next map[string]int) (string, string) {
	m := globalOptionProgramRe.FindStringSubmatchIndex(cmd)
	if m == nil {
		return "", ""
	}
	prog := cmd[m[4]:m[5]]
	opts := shellparse.SubcommandGlobalOptions(prog)
	if len(opts) == 0 {
		return "", ""
	}
	opt := opts[next[prog]%len(opts)]
	next[prog]++
	// A neutral value: no rule reads "v5297", so the probe adds no evidence
	// of its own.
	return cmd[:m[5]] + " " + opt + " v5297" + cmd[m[5]:], opt
}

// subcommandGlobalOptionKnownLeaks are probes that still decide below their
// bare command's BLOCK, each with its reason. Empty at the fix: every probe's
// cut reading is its bare command byte for byte.
var subcommandGlobalOptionKnownLeaks = map[string]string{}

// TestSubcommandGlobalOptionParity is the fitness function for #5297: a
// value-taking global option written before the subcommand does not change
// which subcommand runs, so it must never lower a decision. For every BLOCKing
// corpus command whose program (first word, or after `sudo`) has an entry in
// shellparse's global-option table, the probe inserts one of that program's
// options with a value word after the program word and must still BLOCK.
//
// Bound: one option per command, rotated per program (globalOptionProbe), so
// each corpus command costs two evaluations and every table entry with enough
// commands behind it is reached. The cross product (every option on every
// command) is TestEvaluateQuotedFlags_SubcommandGlobalOptionEveryTableEntry's
// job, on custom rules.
//
// The positive control evaluates each probe as written only (QuotedFlagsOff,
// which skips this reading and the quoted-flag one; the probes carry no quoted
// flag): it must leak, or the sweep could not see the defect. Measured at the
// fix, full tree: see the t.Logf lines.
func TestSubcommandGlobalOptionParity(t *testing.T) {
	t.Parallel()
	engine, allBlocking := blockingBaseline(t)
	var cmds []string
	var ids []string
	for _, tc := range allBlocking {
		if !strings.Contains(tc.Command, "\n") {
			cmds = append(cmds, tc.Command)
			ids = append(ids, tc.ID)
		}
	}
	tried, control := sweepGlobalOptionProbes(t, engine, ids, cmds)
	// Liveness floors, under the measured denominators: a collapsed
	// denominator or a control that stopped leaking means the sweep measures
	// nothing. Measured at the fix: 238 probes / 157 control leaks with
	// packs/premium, 135 / 86 in the OSS tree (premium stripped). The floors
	// must hold in both.
	assertProbeNotVacuous(t, "global option before the subcommand (corpus)", tried, 100)
	assertProbeNotVacuous(t, "global option before the subcommand (corpus), as-written control leaks", control, 60)
}

// TestSubcommandGlobalOptionInlineTPParity is the same sweep over the inline
// `tp:` cases of every BLOCK rule in the packs: the pack YAML is where many
// regex rules keep their only positive examples.
func TestSubcommandGlobalOptionInlineTPParity(t *testing.T) {
	t.Parallel()
	engine, _ := blockingBaseline(t)
	pol := loadTestPolicy(t)
	var cmds, ids []string
	for _, r := range pol.Rules {
		if r.Decision != policy.DecisionBlock || r.Tests == nil {
			continue
		}
		for i, tp := range r.Tests.TP {
			if strings.Contains(tp, "\n") {
				continue
			}
			if engine.Evaluate(tp, nil).Decision != policy.DecisionBlock {
				continue // a separate gap, not caused by the option
			}
			cmds = append(cmds, tp)
			ids = append(ids, fmt.Sprintf("%s#tp%d", r.ID, i))
		}
	}
	tried, control := sweepGlobalOptionProbes(t, engine, ids, cmds)
	// Measured at the fix: 344 probes / 204 control leaks with packs/premium,
	// 129 / 82 in the OSS tree.
	assertProbeNotVacuous(t, "global option before the subcommand (inline TPs)", tried, 60)
	assertProbeNotVacuous(t, "global option before the subcommand (inline TPs), as-written control leaks", control, 20)
}

// sweepGlobalOptionProbes evaluates the probe of each command that BLOCKs bare
// and reports leaks not in subcommandGlobalOptionKnownLeaks. It returns the
// number of probes tried and how many the as-written control lowered.
func sweepGlobalOptionProbes(t *testing.T, engine *policy.Engine, ids, cmds []string) (tried, control int) {
	t.Helper()
	next := map[string]int{}
	perProgram := map[string]int{}
	var leaks []string
	seenKnown := map[string]bool{}
	for i, cmd := range cmds {
		probe, opt := globalOptionProbe(cmd, next)
		if probe == "" {
			continue
		}
		tried++
		perProgram[strings.Fields(strings.TrimPrefix(strings.TrimSpace(cmd), "sudo "))[0]]++
		if engine.EvaluateQuotedFlags(probe, nil, nil, "", policy.QuotedFlagsOff).Decision != policy.DecisionBlock {
			control++
		}
		got := engine.Evaluate(probe, nil)
		if got.Decision == policy.DecisionBlock {
			continue
		}
		if _, ok := subcommandGlobalOptionKnownLeaks[ids[i]]; ok {
			seenKnown[ids[i]] = true
			continue
		}
		leaks = append(leaks, fmt.Sprintf("%s (%s): BLOCK -> %s : %s", ids[i], opt, got.Decision, probe))
	}
	if len(leaks) > 0 {
		t.Errorf("a value-taking global option before the subcommand lowered %d/%d BLOCKing commands (#5297).\n"+
			"The option does not change which subcommand runs; pin a leak by name with its reason only if the probe is not the same command.\n%s",
			len(leaks), tried, joinLines(leaks))
	}
	t.Logf("%d probes, %d leaked, %d known leaks seen; as-written control lowered %d; per program %v",
		tried, len(leaks), len(seenKnown), control, perProgram)
	return tried, control
}
