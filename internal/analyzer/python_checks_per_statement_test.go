package analyzer_test

import (
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// TestPythonChecks_ExcusedPerStatement_5515: text beside a Python program does
// not excuse the program. CommandFacts labels the whole command, so an echo, a
// commit message or a heredoc note anywhere switched the built-in Python
// checks off. A mention inside such text still is only a mention.
func TestPythonChecks_ExcusedPerStatement_5515(t *testing.T) {
	engine := newPipelineEngine(t)
	const (
		rm     = "sem-block-python-" + "rmtree"
		fork   = "sem-block-python-fork-bomb"
		danger = `python3 -c "import shutil; shutil.rmtree('/')"`
		tmp    = `python3 -c "import os; os.remove('/tmp/x')"`
		bomb   = `python3 -c "import os; os.fork(); os.fork()"`
	)
	for _, c := range []struct {
		name, cmd, rule string
		fires           bool
	}{
		{"alone", danger, rm, true},
		{"after echo", "echo cleaning && " + danger, rm, true},
		{"after printf", `printf 'x\n'; ` + danger, rm, true},
		{"between echoes", "echo a\n" + danger + "\necho b", rm, true},
		{"after a commit", `git commit -m "x" && ` + danger, rm, true},
		{"after a heredoc note", "cat > n.txt <<'EOF'\nhello\nEOF\n" + danger, rm, true},
		{"heredoc program", "echo a\npython3 - <<'PY'\nimport shutil\nshutil.rmtree('/etc')\nPY", rm, true},
		{"target set in another statement", `D=/etc; echo a; python3 -c "import shutil; shutil.rmtree('$D')"`, rm, true},
		{"fork bomb after echo", "echo a && " + bomb, fork, true},
		{"substitution in an echo", "echo $(" + danger + ")", rm, true}, // a known gap until #5711
		{"fork bomb in a message", `git commit -m "$(` + bomb + `)"`, fork, true},

		{"program spelled as a path, in an echo", "echo \"Done: $(/usr/bin/" + danger + ")\"", rm, true},
		{"program spelled as a path, after an echo", "echo a && /usr/bin/" + danger, rm, true},
		{"program spelled as a path, fork bomb", "echo \"$(/usr/bin/" + bomb + ")\"", fork, true},

		{"harmless target", "echo a && " + tmp, rm, false},
		{"written to a file", "cat >> f.py <<'EOF'\n" + danger + "\nEOF\necho ok", rm, false},
		{"commit message", `git commit -m "python3 -c 'shutil.rmtree(p)' no longer blocks /"; echo ok`, rm, false},
		{"printed into notes", `printf '%s\n' "python3 -c 'import shutil; shutil.rmtree(/)'" >> notes.md; ls`, rm, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := engine.Evaluate(c.cmd, nil)
			if got := r.Decision == policy.DecisionBlock && slices.Contains(r.TriggeredRules, c.rule); got != c.fires {
				t.Errorf("decided %s %v; %s fires = %v, want %v\n%s", r.Decision, r.TriggeredRules, c.rule, got, c.fires, c.cmd)
			}
		})
	}
}
