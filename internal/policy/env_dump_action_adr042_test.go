package policy

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

const envDumpRule = "sec-audit-env-dump"

// TestEnvDump_NamesTheAct_ADR042: the record names an environment dump on a
// command that prints the environment, and on no other. The rule was the bare
// prefix `env`, `printenv` or `set` (#5550), so every row marked false was
// named, except where a comment says otherwise. The rule's own tp and tn are
// graded by TestParsedRuleInlineTests; these are the shapes around them.
func TestEnvDump_NamesTheAct_ADR042(t *testing.T) {
	engine, _ := packsEngine(t)
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"env --null", true},
		{"env -u HOME LANG=C TZ=UTC", true},
		{`env LANG="en US"`, true},
		{"env --", true},
		{"env -C /srv/app", true},
		{"env env", true},
		{"printenv -0", true},
		{"printenv HOME PATH", true},
		{"env 2>/dev/null", true},
		{"set > vars.txt", true},
		{"command set", true},
		{"set -e; env", true},
		{"(set)", true},
		{"{ printenv; }", true},
		{"if true; then env; fi", true},
		{"echo \"$(env)\"", true},
		{"while read l; do echo $l; done < <(env)", true}, // not named before
		// Only another reading of these names the rule; the AUDIT tie keeps it
		// (ADR-043).
		{`env "LANG=C"`, true},
		{`env LANG=C "TZ=UTC"`, true},
		{`env -u HOME "LANG=C"`, true},
		{"/usr/bin/env", true},
		{"ENV", true},

		{"env -i", false},
		{"env -", false},
		{"env -i LANG=C", false},
		{"env --ignore-environment", false},
		{"env --help", false},
		{"env -vS 'python3 -u' app.py", false},
		// The whole command inside the option's value: `env` stays the program,
		// and only the veto on the option keeps the name off.
		{"env -S 'python3 -u app.py'", false},
		{"env --split-string='python3 app.py'", false},
		{"env -- ls", false},
		{"set -o", false},
		{"set +o", false},
		{"set --", false},
		{"set -", false},
		{"set ''", false},
		{`set "$@"`, false},
		{"set /etc/hosts", false},
		{"set src/pkg/a.go", false},
		{"set -gx EDITOR vim", false},
		{"bash -c 'set -e; make'", false},
		{"printenvs", false},
		{"setsid sleep 1", false},
		{"env/bin/python app.py", false},
		{"echo env", false},                           // was not named either
		{`git commit -m "env; printenv; set"`, false}, // was not named either
	} {
		r := engine.Evaluate(c.cmd, nil)
		if got := slices.Contains(r.TriggeredRules, envDumpRule); got != c.want {
			t.Errorf("%q names %v; an environment dump: %v", c.cmd, r.TriggeredRules, c.want)
		}
	}
}

// TestEnvDump_KnownGaps_ADR042 pins what the match gets wrong, each with the
// reason in ADR-042. A row that fails here was closed: move it to the test
// above and take it out of the ADR.
func TestEnvDump_KnownGaps_ADR042(t *testing.T) {
	engine, _ := packsEngine(t)
	for _, c := range []struct {
		why, cmd string
		named    bool
	}{
		{"a dump, not named: the parser takes a quoted assignment for env's program, and a variable in it keeps the quotes in every reading", `env "LANG=$L"`, false},
		{"a dump, not named: after `--` the parser takes any word for the program", "env -- LANG=C", false},
		{"a dump, not named: so it does with a substitution that supplies the assignments", "env $(cat settings.txt)", false},
		{"the same, in a pipe", "env $(cat settings.txt) | sort", false},
		{"a dump, not named: the value of `-u` in a cluster is taken for the program", "env -0u HOME", false},
		{"a dump, not named: so is the value of `-P`, an option of the BSD env", "env -P /bin", false},
		{"a dump, not named: a value attached to `-u` is read as more option letters, here `S`", "env -uSHELL", false},
		{"a dump, not named: the parser leaves xargs in the program's place", "echo HOME | xargs printenv", false},
		{"not a dump, named: `action:` reads any path of a program", "./env", true},
		{"not a dump, named: an abbreviated long option", "env --ignore-env", true},
		{"not a dump, named: one operand deeper than the globs reach", "set a/b/c/d/e/f/g", true},
		{"not a dump, named: `command -v` looks a program up, and the parser drops the option", "command -v env", true},
		{"the same with -V", "command -V printenv", true},
		{"the same in a condition", "if command -v printenv >/dev/null 2>&1; then echo y; fi", true},
		{"the same in a substitution", `test -x "$(command -v env)"`, true},
		{"the same in an inner shell", "bash -c 'command -v env'", true},
		{"not a dump, named: `sudo -l` asks whether the program is allowed", "sudo -l env", true},
	} {
		r := engine.Evaluate(c.cmd, nil)
		if got := slices.Contains(r.TriggeredRules, envDumpRule); got != c.named {
			t.Errorf("%s: %q names %v", c.why, c.cmd, r.TriggeredRules)
		}
	}

	// A dump that is not named does not outrank an ALLOW of the command after
	// it either: the line decides ALLOW, and AUDIT as soon as the gap closes.
	// The `-0u` row is AUDIT by ADR-048: `env` has an option no reading covers.
	for _, c := range []struct {
		dump string
		want Decision
	}{
		{"env", DecisionAudit},
		{"env LANG=C", DecisionAudit},
		{`env "LANG=C"`, DecisionAudit}, // a further reading drops the quotes, and is stricter here
		{`env "LANG=$L"`, DecisionAllow},
		{"env -- LANG=C", DecisionAllow},
		{"env -0u HOME", DecisionAudit},
	} {
		if r := engine.Evaluate(c.dump+"; jupyter lab", nil); r.Decision != c.want {
			t.Errorf("%q before an allowed command decides %s %v, want %s", c.dump, r.Decision, r.TriggeredRules, c.want)
		}
	}
}

// TestEnvDump_AnAllowIsNoLongerOutranked_ADR042 pins the one decision the
// change moves. The wide rule's AUDIT also outranked an ALLOW rule that reads
// through `env`. Now `env X=1 <command>` decides what `X=1 <command>` and
// `nice <command>` always did. X is a neutral name on purpose: an assignment
// that a rule stops is the subject of ADR-044 (#5584), and of
// TestEnvDump_UnreadEnvSpellings_ADR042 where ADR-044 does not read it.
func TestEnvDump_AnAllowIsNoLongerOutranked_ADR042(t *testing.T) {
	engine, _ := packsEngine(t)
	const cmd = "rm -rf /tmp/build"
	for _, prefix := range []string{"", "X=1 ", "nice ", "env X=1 "} {
		if r := engine.Evaluate(prefix+cmd, nil); r.Decision != DecisionAllow {
			t.Errorf("%q decides %s %v, want ALLOW", prefix+cmd, r.Decision, r.TriggeredRules)
		}
	}
	// The target decides, not the wrapper.
	if r := engine.Evaluate("env X=1 rm -rf /etc", nil); r.Decision != DecisionBlock {
		t.Errorf("env X=1 rm -rf on a system folder decides %s %v, want BLOCK", r.Decision, r.TriggeredRules)
	}
}

// TestEnvDump_UnreadEnvSpellings_ADR042 pins the finding adversarial pass 2
// reported and ADR-048 (#5587) answered (ADR-042, "Closed after review"). In the
// `env` spellings ADR-044 does not read, a dangerous assignment or a privileged
// wrapper in front of an allowed program decided ALLOW on this rule alone.
// Before #5550 the bare prefix `env` recorded these lines as AUDIT, and with
// ADR-048 they are AUDIT again: the allow rule does not win behind an `env` the
// engine cannot read. Nothing ever stopped them, and nothing does now: a row
// whose twin is a BLOCK is recorded, not stopped.
//
// A row that decides ALLOW again means ADR-048's floor no longer covers the
// shape: that is a decision below main.
//
// Each row holds the spelling that is not read, the same command in a spelling
// that is read (the positive control), and the command without `env` (the
// twin). The control has to decide what the twin decides.
func TestEnvDump_UnreadEnvSpellings_ADR042(t *testing.T) {
	const (
		lab     = "jupyter lab"
		convert = "jupyter nbconvert --to html a.ipynb"

		allowLab     = "ts-allow-jupyter-interactive"
		allowConvert = "ts-allow-jupyter-nbconvert-format"
	)
	type row struct{ shape, unread, allowedBy, read, twin string }
	check := func(t *testing.T, e *Engine, rows []row, want Decision, rule string) {
		t.Helper()
		for _, r := range rows {
			if got := evalBrace(e, r.unread); got.Decision != DecisionAudit || slices.Contains(got.TriggeredRules, r.allowedBy) {
				t.Errorf("%s: %q decides %s %v, pinned at AUDIT without %s", r.shape, r.unread, got.Decision, got.TriggeredRules, r.allowedBy)
			}
			for _, c := range []string{r.read, r.twin} {
				if got := evalBrace(e, c); got.Decision != want || !slices.Contains(got.TriggeredRules, rule) {
					t.Errorf("%s: control %q decides %s %v, want %s by %s", r.shape, c, got.Decision, got.TriggeredRules, want, rule)
				}
			}
		}
	}

	// The privileged wrapper is recorded by a community rule.
	t.Run("privileged wrapper", func(t *testing.T) {
		engine, _ := packsEngine(t)
		check(t, engine, []row{
			// Main, twin: AUDIT.
			{"the first operand is a substitution", "env $(cat settings.txt) sudo " + lab, allowLab,
				"env sudo " + lab, "sudo " + lab},
			// Main, twin: AUDIT.
			{"env started by xargs", "cat list | xargs env sudo " + convert, allowConvert,
				"env sudo " + convert, "cat list | xargs sudo " + convert},
			// Main, twin: AUDIT.
			{"split-string in a cluster of options", "env -vS 'sudo " + convert + "'", allowConvert,
				"env -S 'sudo " + convert + "'", "sudo " + convert},
			// Main, twin: AUDIT.
			{"zsh-only process substitution on the line", "env sudo " + lab + " =(ls)", allowLab,
				"env sudo " + lab, "sudo " + lab + " =(ls)"},
		}, DecisionAudit, "ts-audit-sudo")
	})

	// ts-block-interpreter-path-poison-wrapper is premium.
	t.Run("dangerous assignment", func(t *testing.T) {
		ossbuild.SkipPremiumSized(t)
		poisonLab, poisonConvert := envModulePath+" "+lab, envModulePath+" "+convert
		check(t, envAssignmentEngine(t), []row{
			// Main, twin: BLOCK.
			{"the first operand is a substitution", "env $(cat settings.txt) " + poisonLab, allowLab,
				"env " + poisonLab, poisonLab},
			// Main, twin: BLOCK.
			{"the first operand is a variable", "env ${EXTRA_ENV} " + poisonLab, allowLab,
				"env " + poisonLab, poisonLab},
			// Main, twin: BLOCK.
			{"the first operand is a quoted array", `env "${args[@]}" ` + poisonLab, allowLab,
				"env " + poisonLab, poisonLab},
			// Main, twin: BLOCK.
			{"env started by xargs", "cat list | xargs env " + poisonConvert, allowConvert,
				"cat list | env " + poisonConvert, "cat list | " + poisonConvert},
			// Main, twin: BLOCK.
			{"zsh-only background operator on the line", "env " + poisonLab + " &!", allowLab,
				"env " + poisonLab + " &", poisonLab + " &!"},
		}, DecisionBlock, "ts-block-interpreter-path-poison-wrapper")
	})
}
