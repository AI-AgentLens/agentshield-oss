package policy

import (
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// #5584: `env NAME=value program` does what `NAME=value program` does, but
// the parser takes env off with its assignments, so a rule anchored on a
// prefix assignment did not see one handed to env. A rule anchored on the
// start of a statement did not see a program behind a bare env either.

// envAssignmentPolicy is the shipped packs: community, and premium where the
// tree has it.
func envAssignmentPolicy(t *testing.T) *Policy {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the probes are POSIX shell")
	}
	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if ossbuild.PremiumPacksPresent() {
		if merged, _, err = LoadPacks("../../packs/premium", merged); err != nil {
			t.Fatal(err)
		}
	}
	return merged
}

func envAssignmentEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngineWithAnalyzers(envAssignmentPolicy(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func evalEnvAssignment(e *Engine, c string, mode EnvAssignmentMode) EvalResult {
	n := normalize.NormalizeCommand(c, "/tmp")
	return e.EvaluateEnvAssignment(c, n.Paths, n.Parsed, "/tmp", mode)
}

// The assignments of the issue, assembled here so that no line of this file
// is one: a world-writable directory and a history size of 0.
var (
	envTmp        = "/tm" + "p/evil"
	envModulePath = "PYTHON" + "PATH=" + envTmp
	envNodePath   = "NODE_" + "PATH=" + envTmp
	envLibPath    = "LD_LIBRARY_" + "PATH=" + envTmp
	envHistSize   = "HIST" + "SIZE=0"
)

// envAssignmentRows pairs an env spelling with its plain-prefix twin.
func envAssignmentRows(assign, prog string) map[string]string {
	name, value, _ := strings.Cut(assign, "=")
	twin := assign + " " + prog
	return map[string]string{
		"env " + twin:                                 twin,
		"/usr/bin/env " + twin:                        twin,
		`"env" ` + twin:                               twin,
		"env -i " + twin:                              twin,
		"env -u HOME " + twin:                         twin,
		"env --unset=HOME -- " + twin:                 twin,
		"env -C /srv " + twin:                         twin,
		"env A=1 " + twin:                             "A=1 " + twin,
		"env " + assign + " B=2 " + prog:              assign + " B=2 " + prog,
		`env "` + assign + `" ` + prog:                twin,
		"env " + name + `="` + value + `" ` + prog:    name + `="` + value + `" ` + prog,
		"sudo env " + twin:                            twin,
		"nice -n 5 env " + twin:                       twin,
		"sudo " + twin:                                twin,
		"sudo -u root " + twin:                        twin,
		"sudo -E -- " + twin:                          twin,
		"sudo " + assign + " -E " + prog:              twin,
		"sudo B=2 " + twin:                            "B=2 " + twin,
		"sudo '" + assign + "' " + prog:               twin,
		"bash -c 'sudo " + twin + "'":                 "bash -c '" + twin + "'",
		"env env " + twin:                             twin,
		"true && env " + twin:                         "true && " + twin,
		"bash -c 'env " + twin + "'":                  "bash -c '" + twin + "'",
		"echo x\nenv " + twin + "\necho y":            "echo x\n" + twin + "\necho y",
		"env " + twin + " 2>/dev/null":                twin + " 2>/dev/null",
		"if true; then env " + twin + "; fi":          "if true; then " + twin + "; fi",
		"env " + assign + " env B=2 " + prog:          assign + " B=2 " + prog,
		"env --ignore-environment " + twin + " && ls": twin + " && ls",

		// Spellings env accepts and the parser's wrapper strip misreads: it
		// takes the quoted word, or an option's value, for the program. The
		// strip is unchanged; only this reading walks env's operands as env
		// does.
		"env '" + assign + "' " + prog:               twin,
		`env -- "` + assign + `" ` + prog:            twin,
		`env -i "` + assign + `" ` + prog:            twin,
		`env -u HOME "` + assign + `" ` + prog:       twin,
		`env -i -u HOME -- '` + assign + `' ` + prog: twin,
		"env -iu HOME " + twin:                       twin,
		"env -uHOME " + twin:                         twin,
		"env -C/srv " + twin:                         twin,
		"env -P /bin " + twin:                        twin,
		"env -P/bin " + twin:                         twin,
	}
}

// Every env spelling decides at least what its plain-prefix twin decides, on
// both evaluation paths, and names the twin's rule when the reading raised it.
func TestEnvAssignment_DecidesAsItsPrefixTwin_5584(t *testing.T) {
	// ts-block-interpreter-path-poison-wrapper and
	// ts-block-ld-library-path-inline are premium.
	ossbuild.SkipPremiumSized(t)
	pol := envAssignmentPolicy(t)
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	for path, e := range map[string]*Engine{"pipeline": pipeline, "regex-only": fallback} {
		blocked, raised := 0, 0
		for _, a := range []struct{ assign, rule string }{
			{envModulePath, "ts-block-interpreter-path-poison-wrapper"},
			{envNodePath, "ts-block-interpreter-path-poison-wrapper"},
			{envLibPath, "ts-block-ld-library-path-inline"},
			{envHistSize, "ts-block-history-tamper"},
		} {
			for cmd, twin := range envAssignmentRows(a.assign, "make test") {
				want := evalBrace(e, twin)
				got := evalBrace(e, cmd)
				if preDowngradeRank(got) < preDowngradeRank(want) {
					t.Errorf("%s: %q decides %s %v, below its twin %q: %s %v", path, cmd, got.Decision, got.TriggeredRules, twin, want.Decision, want.TriggeredRules)
				}
				if want.Decision != DecisionBlock {
					continue
				}
				blocked++
				if !slices.Contains(got.TriggeredRules, a.rule) {
					t.Errorf("%s: %q names %v, not the aliased rule %s", path, cmd, got.TriggeredRules, a.rule)
				}
				if evalEnvAssignment(e, cmd, EnvAssignmentOff).Decision != DecisionBlock {
					raised++
				}
			}
		}
		// The denominator: twins that BLOCK, and rows only this layer raises.
		t.Logf("%s: %d twins BLOCK, %d of their env forms are raised by this layer", path, blocked, raised)
		if blocked < 110 || raised < 100 {
			t.Errorf("%s: only %d twins BLOCK and %d rows need the layer: the rows no longer exercise #5584", path, blocked, raised)
		}
	}
}

// envBareRows pairs an env spelling without an assignment with the command it
// runs.
func envBareRows(prog string) map[string]string {
	return map[string]string{
		"env " + prog:                         prog,
		"/usr/bin/env " + prog:                prog,
		`"env" ` + prog:                       prog,
		"env -i " + prog:                      prog,
		"env -u HOME " + prog:                 prog,
		"env -C /srv " + prog:                 prog,
		"env -- " + prog:                      prog,
		"env env " + prog:                     prog,
		"sudo env " + prog:                    "sudo " + prog,
		"env nice " + prog:                    "nice " + prog,
		"true && env " + prog:                 "true && " + prog,
		"bash -c 'env " + prog + "'":          "bash -c '" + prog + "'",
		"env " + prog + " 2>/dev/null; ls -l": prog + " 2>/dev/null; ls -l",

		// The parser's wrapper strip takes the option's value for the
		// program in these.
		"env -iu HOME " + prog: prog,
		"env -P /bin " + prog:  prog,
	}
}

// env without an assignment is transparent too: every spelling decides at
// least what the program decides without env, on both evaluation paths. The
// rule that records any command starting with env (sec-audit-env-dump) is
// taken out first: it decides AUDIT for every row here, which hides what the
// reading does, and #5550 narrows it.
func TestEnvAssignment_BareEnvDecidesAsTheProgram_5584(t *testing.T) {
	pol := envAssignmentPolicy(t)
	n := len(pol.Rules)
	pol.Rules = slices.DeleteFunc(slices.Clone(pol.Rules), func(r Rule) bool { return r.ID == "sec-audit-env-dump" })
	if len(pol.Rules) != n-1 {
		t.Fatalf("%d rules removed, want 1: is sec-audit-env-dump renamed?", n-len(pol.Rules))
	}
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	for path, e := range map[string]*Engine{"pipeline": pipeline, "regex-only": fallback} {
		rows, raised := 0, 0
		for _, prog := range []string{
			"sudo jupyter lab", // recorded by a rule anchored on sudo, over the ALLOW for the program
			"rm -r" + "f /etc", // stopped as a segment
			"jupyter lab",      // allowed: must stay allowed
			"make test",        // no rule
		} {
			for cmd, bare := range envBareRows(prog) {
				want, got := evalBrace(e, bare), evalBrace(e, cmd)
				rows++
				if preDowngradeRank(got) < preDowngradeRank(want) {
					t.Errorf("%s: %q decides %s %v, below %q: %s %v", path, cmd, got.Decision, got.TriggeredRules, bare, want.Decision, want.TriggeredRules)
				}
				off := evalEnvAssignment(e, cmd, EnvAssignmentOff)
				if preDowngradeRank(got) == preDowngradeRank(off) {
					continue
				}
				raised++
				if preDowngradeRank(got) > preDowngradeRank(want) {
					t.Errorf("%s: %q raised to %s %v, above %q: %s", path, cmd, got.Decision, got.TriggeredRules, bare, want.Decision)
				}
			}
		}
		t.Logf("%s: %d rows, %d raised by this layer", path, rows, raised)
		if raised < 8 {
			t.Errorf("%s: only %d rows need the layer: they no longer exercise a bare env", path, raised)
		}
	}
}

// The history-size row holds with the community packs alone.
func TestEnvAssignment_CommunityRow_5584(t *testing.T) {
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	r := evalBrace(e, "env "+envHistSize+" make test")
	if r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, "ts-block-history-tamper") {
		t.Errorf("decided %s %v, want BLOCK ts-block-history-tamper", r.Decision, r.TriggeredRules)
	}
}

// One more evasion on top does not hide the assignment again: when a layer
// below has something to rewrite in the reading, the all-rewrites pass reads
// it (EvaluateEnvAssignment, "Cost").
func TestEnvAssignment_ComposesWithOneMoreReading_5584(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // the module-path rule is premium
	e := envAssignmentEngine(t)
	alias := strings.Replace(envModulePath, "/tm"+"p", "/private/var/tm"+"p", 1)
	twin := alias + " make test"
	if r := evalBrace(e, twin); r.Decision != DecisionBlock {
		t.Fatalf("control: the twin decides %s %v; the row needs a twin that BLOCKs through the /private reading", r.Decision, r.TriggeredRules)
	}
	if r := evalBrace(e, "env "+twin); r.Decision != DecisionBlock {
		t.Errorf("env form decides %s %v, its twin BLOCKs", r.Decision, r.TriggeredRules)
	}
}

// Ordinary uses of env decide, and record, exactly as with the layer off.
func TestEnvAssignment_ControlsDoNotMove_5584(t *testing.T) {
	e := envAssignmentEngine(t)
	for _, c := range []string{
		"env",
		"env | sort",
		"env A=1",
		"env make test",
		"env -i make test",
		"/usr/bin/env python3 -m pytest",
		"env $(cat config.txt) make test",
		"env A=1 make test",
		"env NODE_ENV=production npm run build",
		"env -i PATH=/usr/bin:/bin make test",
		"env PYTHON" + "PATH=./src pytest",
		"env CGO_ENABLED=0 GOOS=linux go build ./...",
		"/usr/bin/env GOFLAGS=-mod=mod go vet ./...",
		"env \"GREETING=hello world\" ./run.sh",
		"grep 'env " + envHistSize + " x' notes.md",
		"make env A=1",
		"sudo make A=1",
		"sudo A=1 make test",
		"sudo -u postgres PGHOST=localhost psql -c 'select 1'",
		"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y jq",
		"sudo NODE_ENV=production npm run build",
		"sudo CGO_ENABLED=0 go build ./...",
		"sudo PATH=\"$PATH\" make install",
	} {
		off := evalEnvAssignment(e, c, EnvAssignmentOff)
		on := evalEnvAssignment(e, c, EnvAssignmentStricter)
		if !reflect.DeepEqual(on, off) {
			t.Errorf("control %q: %s %v with the layer, %s %v without", c, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
		}
	}
}

// env runs programs. Behind it a word that only a shell knows runs nothing, so
// the command decides, and records, exactly as with the layer off, on both
// evaluation paths, with bodies that BLOCK when a shell runs them.
func TestEnvAssignment_ShellOnlyWordsDoNotMove_5584(t *testing.T) {
	pol := envAssignmentPolicy(t)
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	stop := "rm -r" + "f /etc"
	for path, e := range map[string]*Engine{"pipeline": pipeline, "regex-only": fallback} {
		wouldRise := 0
		for _, word := range []string{
			"eval", "source", ".", "exec", "export", "unset", "set", "trap", "declare",
			"typeset", "local", "readonly", "shift", "return", "break", "continue", "let",
			"builtin", "alias", "cd", "read", "mapfile", "hash", "enable", "shopt",
			"autoload", "emulate", "setopt", "unsetopt", "zmodload", "zstyle",
			"noglob", "nocorrect", "repeat", "sched",
			"if", "then", "while", "do", "case", "function", "!", "{", "[[",
		} {
			for _, rest := range []string{" '" + stop + "'", " " + stop, " " + envHistSize, " x"} {
				bare := evalBrace(e, word+rest)
				for _, front := range []string{"env ", "env -i ", "/usr/bin/env -u HOME ", "env A=1 ", "env " + envHistSize + " ", "sudo env "} {
					c := front + word + rest
					off := evalEnvAssignment(e, c, EnvAssignmentOff)
					on := evalEnvAssignment(e, c, EnvAssignmentStricter)
					if !reflect.DeepEqual(on, off) {
						t.Errorf("%s: %q: %s %v with the layer, %s %v without", path, c, on.Decision, on.TriggeredRules, off.Decision, off.TriggeredRules)
					}
					if preDowngradeRank(bare) > preDowngradeRank(off) {
						wouldRise++
					}
				}
			}
		}
		// The denominator: rows that would rise if env were taken off.
		t.Logf("%s: %d rows would rise without the exclusion", path, wouldRise)
		if wouldRise < 5 {
			t.Errorf("%s: only %d rows would rise without the exclusion: they cannot show it works", path, wouldRise)
		}
	}
}

// envAssignmentInlineCases is every shell rule's inline TP and TN, as written
// and behind env with one harmless assignment.
func envAssignmentInlineCases(pol *Policy) []string {
	var out []string
	for _, r := range pol.Rules {
		if r.Tests == nil {
			continue
		}
		for _, c := range append(append([]string(nil), r.Tests.TP...), r.Tests.TN...) {
			out = append(out, c, "env "+c, "env ZZ=1 "+c)
		}
	}
	return out
}

// The reading only raises, and only to what the plain-prefix text decides on
// its own: over every inline case, with and without env in front. On an equal
// decision the record stays as it is, and each name the tie notes beside it
// (ADR-043) is one the plain-prefix text has when it is typed.
func TestEnvAssignment_RaisesOnlyToTheTwin_5584(t *testing.T) {
	pol := envAssignmentPolicy(t)
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	cases := envAssignmentInlineCases(pol)
	stride := 7
	if testing.Short() {
		stride = 70
	}
	compared, read, raised, named := 0, 0, 0, 0
	for i := 0; i < len(cases); i += stride {
		c := cases[i]
		off := evalEnvAssignment(e, c, EnvAssignmentOff)
		on := evalEnvAssignment(e, c, EnvAssignmentStricter)
		compared++
		if preDowngradeRank(on) < preDowngradeRank(off) {
			t.Errorf("%q: %s with the layer, below %s without", c, on.Decision, off.Decision)
		}
		twin := shellparse.EnvAssignmentPrefix(c)
		if twin == "" {
			if !reflect.DeepEqual(on, off) {
				t.Errorf("%q has no reading, yet its result moved", c)
			}
			continue
		}
		read++
		if preDowngradeRank(on) == preDowngradeRank(off) {
			added := on.tied.rules[len(off.tied.rules):]
			if on.tied = off.tied; !reflect.DeepEqual(on, off) {
				t.Errorf("%q: equal decision, different record", c)
			}
			if len(added) > 0 {
				named++
				typed := e.Evaluate(twin, nil)
				for _, id := range added {
					if !slices.Contains(typed.TriggeredRules, id) {
						t.Errorf("%q gains %s; its twin names %v", c, id, typed.TriggeredRules)
					}
				}
			}
			continue
		}
		raised++
		if want := evalEnvAssignment(e, twin, EnvAssignmentOff); preDowngradeRank(on) > preDowngradeRank(want) {
			t.Errorf("%q raised to %s; its twin decides %s", c, on.Decision, want.Decision)
		}
	}
	t.Logf("compared %d commands, %d have a reading, %d raised, %d gain a name", compared, read, raised, named)
	if read < compared/6 {
		t.Errorf("only %d of %d commands have a reading: the cases no longer exercise it", read, compared)
	}
}
