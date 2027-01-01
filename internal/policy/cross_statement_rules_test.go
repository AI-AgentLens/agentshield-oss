package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// TestCrossStatementRules: a rule whose text pattern started in one statement
// and ended in another reads the parsed command instead (#5245). Each harmless
// row stopped before the move, and the attack must still be stopped through
// every shape that carries a command to a shell on this machine.
func TestCrossStatementRules(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := newAllPacksEngine(t)
	const rule, attack = "ts-block-cicd-write", `echo x > .github/workflows/x.yml`
	for _, carrier := range []string{
		"A", "make; A", "make && A", "if true; then A; fi", "(A)", "x=$(A)", "A &", "nohup A", "env X=1 A",
		"bash <<'E'\nA\nE", "bash -c \"$(cat <<'X'\nA\nX\n)\"", "cat > r.sh <<'E'\nA\nE\nbash r.sh",
	} {
		i := slices.Index([]byte(carrier), 'A')
		cmd := carrier[:i] + attack + carrier[i+1:]
		if r := e.Evaluate(cmd, nil); r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, rule) {
			t.Errorf("%s %v, want BLOCK by %s\n\t%s", r.Decision, r.TriggeredRules, rule, cmd)
		}
	}
	for _, cmd := range []string{
		`printf 'x' > timing.json && cp work/.github/workflows/ci.yml outputs/`,
		`echo "a: $(ls x 2>/dev/null) b: $(cat d/.github/workflows/x.yml)"`,
		`echo done > log.txt && grep -n run: .github/workflows/ci.yml`,
	} {
		if r := e.Evaluate(cmd, nil); r.Decision == DecisionBlock {
			t.Errorf("BLOCK by %v, want no stop\n\t%s", r.TriggeredRules, cmd)
		}
	}
}

// TestCICDWrite_TheWorkingFolderIsNotTheFile: a rule sees a relative path with
// the working folder in front. A home called travis, or a project in a folder
// called workflows, must not stop every write in it. In the workflow folder
// itself a bare name is the file.
func TestCICDWrite_TheWorkingFolderIsNotTheFile(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := newAllPacksEngine(t)
	root := t.TempDir()
	for dir, want := range map[string]bool{
		"home/travis/app":       false,
		"dev/workflows/app":     false,
		"dev/circleci/app":      false,
		"dev/Jenkinsfile.d/app": false,
		"dev/app":               false,
		".github/workflows":     true,
		".circleci/src":         true,
	} {
		cwd := filepath.Join(root, filepath.FromSlash(dir))
		if err := os.MkdirAll(cwd, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range []string{`echo x > build.yml`, `sed -i s/a/b/ service.yml`, `pytest > out.txt`} {
			n := normalize.NormalizeCommand(cmd, cwd)
			if r := e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, cwd); (r.Decision == DecisionBlock) != want {
				t.Errorf("in %s: %s: %s %v, want stopped = %v", dir, cmd, r.Decision, r.TriggeredRules, want)
			}
		}
	}
}
