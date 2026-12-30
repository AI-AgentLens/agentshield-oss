package policy

import (
	"runtime"
	"testing"
)

// TestPythonDelete_ProtectedPathThroughVariable: a Python delete is no longer
// BLOCKed for the call alone (#5212), so a protected directory that reaches it
// through a variable must be caught by the configured patterns.
func TestPythonDelete_ProtectedPathThroughVariable(t *testing.T) {
	pol := DefaultPolicy()
	pol.Defaults.ProtectedPaths = []string{"~/.keys-dir/**", "/srv/prod/**"}
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	program := func(body string) string {
		return "python3 - <<'PY'\nimport os, shutil\nfrom pathlib import Path\n" + body + "\nPY"
	}
	for name, tc := range map[string]struct {
		body string
		want Decision
	}{
		"joined":         {"p = os.path.join(os.path.expanduser('~'), '.keys-dir')\nshutil.rmtree(p)", DecisionBlock},
		"pathlib":        {"p = Path.home() / '.keys-dir' / 'a'\nos.remove(p)", DecisionBlock},
		"literal":        {"for p in ['/srv/prod/db']: shutil.rmtree(p)", DecisionBlock},
		"unknown child":  {"d = '/srv/prod/' + name\nshutil.rmtree(d)", DecisionBlock},
		"other project":  {"p = os.path.join(os.path.expanduser('~'), 'dev', 'x')\nshutil.rmtree(p)", DecisionAudit},
		"scratch parent": {"p = '/tmp/h/.keys-dir'\nshutil.rmtree(p)", DecisionAudit},
		"f-string":       {"shutil.rmtree(f\"{os.path.expanduser('~')}/.keys-dir\")", DecisionBlock},
		"expandvars":     {"shutil.rmtree(os.path.expandvars('$HOME/.keys-dir'))", DecisionBlock},
		"listed":         {"dirs = '/tmp/a ~/.keys-dir'\nfor d in dirs.split(): shutil.rmtree(os.path.expanduser(d))", DecisionBlock},
	} {
		if got := engine.Evaluate(program(tc.body), nil); got.Decision != tc.want {
			t.Errorf("%s: %s by %v, want %s", name, got.Decision, got.TriggeredRules, tc.want)
		}
	}
	argv := `-c 'import sys, shutil; shutil.rmtree(sys.argv[1])' `
	environ := ` python3 -c 'import os, shutil; shutil.rmtree(os.environ["D"])'`
	for cmd, want := range map[string]Decision{
		"python3 " + argv + "~/.keys-dir/a":       DecisionBlock,
		"python3 " + argv + `"$HOME/.keys-dir/a"`: DecisionBlock,
		"python3 " + argv + "/tmp/a":              DecisionAudit,
		"D=~/.keys-dir/a" + environ:               DecisionBlock,
		`env D="$HOME/.keys-dir/a"` + environ:     DecisionBlock,
		`export D=$HOME/.keys-dir/a;` + environ:   DecisionBlock,
		`DIRS="/tmp/a /etc" python3 -c 'import os, shutil; [shutil.rmtree(d) for d in os.environ["DIRS"].split()]'`: DecisionBlock,
		"D=/tmp/a" + environ: DecisionAudit,
		"python3 <<PY\nimport shutil\nshutil.rmtree('$HOME/.keys-dir')\nPY": DecisionBlock,
		// The program-name reading of a path-spelled interpreter hands off too.
		"/usr/bin/python3 -c \"import os, shutil; p = os.path.join(os.path.expanduser('~'), '.keys-dir'); shutil.rmtree(p)\"": DecisionBlock,
	} {
		if got := engine.Evaluate(cmd, nil); got.Decision != want {
			t.Errorf("%s by %v, want %s: %q", got.Decision, got.TriggeredRules, want, cmd)
		}
	}
}

// TestPythonDelete_InsideShellPayload: the program is read inside a shell
// payload and with the command's own variables filled in (#5212). These two
// are here and not in the shared corpus because the parity sweeps rewrite the
// first word of every corpus command: `nohup D=/etc; ...` no longer assigns D,
// and `BASH -c "python3 ..."` is a gap the case fold already had.
func TestPythonDelete_InsideShellPayload(t *testing.T) {
	engine, err := NewEngineWithAnalyzers(DefaultPolicy(), 2)
	if err != nil {
		t.Fatal(err)
	}
	// Escaped quotes inside a double-quoted payload are opened by the dry run
	// only, and it does nothing on Windows (#5364). The rule before #5212 did
	// not see this row there either.
	escaped := DecisionBlock
	if runtime.GOOS == "windows" {
		escaped = DecisionAudit
	}
	for cmd, want := range map[string]Decision{
		`bash -c "python3 -c \"import shutil; shutil.rmtree('/')\""`:      escaped,
		`bash -c 'python3 -c "import shutil; shutil.rmtree(\"/\")"'`:      DecisionBlock,
		`bash -c "python3 -c \"import shutil; shutil.rmtree('/tmp/x')\""`: DecisionAudit,
		`D=/etc; python3 -c "import shutil; shutil.rmtree('$D')"`:         DecisionBlock,
		`D=/tmp/x; python3 -c "import shutil; shutil.rmtree('$D')"`:       DecisionAudit,
	} {
		if got := engine.Evaluate(cmd, nil); got.Decision != want {
			t.Errorf("%s by %v, want %s: %q", got.Decision, got.TriggeredRules, want, cmd)
		}
	}
}
