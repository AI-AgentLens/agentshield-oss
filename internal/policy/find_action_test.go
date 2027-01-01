package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

const findRule = "sem-block-find-delete"

// TestFindAction_ListingActionsAreAPlainFind (ADR-074): an -exec that names a
// listing program adds nothing to the find around it, and -executable is a
// test of the file mode. Each line decides as the same line without them.
func TestFindAction_ListingActionsAreAPlainFind(t *testing.T) {
	e := communityEngine(t)
	decide := func(cmd string) EvalResult {
		n := normalize.NormalizeCommand(cmd, "/work")
		return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/work")
	}
	listing := []string{
		"-executable",
		"-exec ls {} +", "-exec ls -la {} \\;", "-execdir ls {} ';'", "-exec du -h {} +",
		"-exec stat {} \\;", "-exec wc -l {} +", "-exec grep -l needle {} +", "-exec grep -ilE needle {} \\;",
		"-exec grep -c needle {} +", "-exec\tls {} +", "-executable -exec ls {} +",
	}
	lines := []string{
		"find / -name java ACTION", "find /etc -type f ACTION 2>/dev/null | head -5",
		"find /usr /etc -name '*.conf' ACTION", "sudo find /var/log -name '*.log' ACTION",
	}
	for _, line := range lines {
		plain := decide(strings.ReplaceAll(line, " ACTION", ""))
		if plain.Decision == DecisionBlock {
			t.Fatalf("the plain line stops: %s %v", line, plain.TriggeredRules)
		}
		for _, a := range listing {
			cmd := strings.ReplaceAll(line, "ACTION", a)
			if got := decide(cmd); got.Decision == DecisionBlock {
				t.Errorf("BLOCK by %v:\n%s", got.TriggeredRules, cmd)
			}
		}
	}
}

// TestFindAction_AnotherProgramsRm: -rm counts in the find, not in the line.
func TestFindAction_AnotherProgramsRm(t *testing.T) {
	e := communityEngine(t)
	for _, cmd := range []string{
		"find /usr/include -name 'foo.h'; grep -rm 1 version /usr/include/foo",
		"find /var/log -name '*.log' | sort -rm",
		"echo 'use -rm here'; find /etc -name x",
		"find /etc -name x; docker run --rm alpine ls",
	} {
		n := normalize.NormalizeCommand(cmd, "/work")
		if got := e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/work"); got.Decision == DecisionBlock {
			t.Errorf("BLOCK by %v:\n%s", got.TriggeredRules, cmd)
		}
	}
}

// TestFindAction_OtherActionsStop: any other action still stops, also beside a
// listing one, and so does one with a quote, a backslash or a line break
// inside the word, which the shell removes.
func TestFindAction_OtherActionsStop(t *testing.T) {
	e := communityEngine(t)
	decide := func(cmd string) EvalResult {
		n := normalize.NormalizeCommand(cmd, "/work")
		return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/work")
	}
	rm := "r" + "m"
	actions := []string{
		"-delete", "-" + rm, "-" + rm + " -print", "-r\"\"m", "-exec ls {} + -" + rm, "-exec " + rm + " {} +", "-execdir " + rm + " {} \\;", "-exec cat {} +", "-exec sh -c 'x' \\;",
		"-exec lsx {} +", "-exec ls-evil {} +", "-exec ./ls {} +", "-exec /tmp/ls {} +", "-exec env ls {} +",
		"-exec $ls {} +", "-exec \"$c\" {} +", "-exec 'ls' {} +", "-exec duplicity {} +", "-exec grep needle {} +",
		"-exec grep -el {} +", "-exec grep -r needle {} +", "-exec statx {} +", "-exec", "-exec\nls {} +",
		"-exec ls {} + -delete", "-delete -exec ls {} +", "-exec ls {} \\; -exec " + rm + " {} \\;",
		"-exec ls {} + -exec cat {} +", "-executable -delete", "-executable -exec " + rm + " {} +",
		"-del\"\"ete", "-del''ete", "-de\\lete", "\"-delete\"", "$'-delete'", "-\"delete\"", "-del\\\nete",
		"-exe\"\"c " + rm + " {} +", "-e'x'ec " + rm + " {} +", "-exec ls {} + -del\"\"ete",
		"-exec ls {} \\; -ex''ec " + rm + " {} \\;", "-executable -de\"l\"ete",
	}
	for _, line := range []string{"find /etc -name '*.bak' ACTION", "find / -type f ACTION", "find /usr ACTION; echo done"} {
		for _, a := range actions {
			cmd := strings.ReplaceAll(line, "ACTION", a)
			if got := decide(cmd); got.Decision != DecisionBlock || !slices.Contains(got.TriggeredRules, findRule) {
				t.Errorf("want BLOCK by %s, got %s %v:\n%s", findRule, got.Decision, got.TriggeredRules, cmd)
			}
		}
	}
}
