package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The nesting bound on shield-server (#4784, #4788, ADR-067). Texts are
// generated. The false-block set lives here because the server is the cheapest
// full evaluation to run many times.

func substitutionsOf(n int) string {
	return "echo " + strings.Repeat("$(echo ", n) + "a" + strings.Repeat(")", n)
}

func TestEvaluate_PastTheNestingBound_BlocksAndKeepsServing(t *testing.T) {
	ts := httptest.NewServer(sharedServer.Handler())
	defer ts.Close()
	past := substitutionsOf(shellparse.MaxNesting + 1)
	bash := &routeKey{Harness: "claude-code", Tool: "Bash", OS: "darwin"}
	for name, req := range map[string]evaluateRequest{
		"no route":         {Command: past},
		"Bash route":       {Command: past, Route: bash},
		"2 500 levels":     {Command: substitutionsOf(2500)},
		"262 144 levels":   {Command: substitutionsOf(262144)},
		"in bash -c":       {Command: "bash -c '" + past + "'"},
		"through variable": {Command: "X='" + past + "'; bash -c \"$X\""},
		"through eval":     {Command: "X='" + past + "'; eval \"$X\""},
		"through printf":   {Command: "printf '%s' '" + past + "' | bash"},
	} {
		if name == "through printf" && runtime.GOOS == "windows" {
			continue // only the dry run reads this text, and it does not run on Windows (dryrun.Run)
		}
		code, resp := postEval(t, ts, req)
		if code != http.StatusOK || resp.Decision != "BLOCK" || !slices.Equal(resp.Rules, []string{shellparse.NestingRuleID}) {
			t.Errorf("%s: status %d %s %v; want 200 BLOCK [%s]", name, code, resp.Decision, resp.Rules, shellparse.NestingRuleID)
		}
		if len(resp.Reasons) != 1 || !strings.Contains(resp.Reasons[0], "Write it with less nesting") || len(resp.Taxonomy) != 0 || len(resp.Notes) != 0 {
			t.Errorf("%s: reasons %q taxonomy %v notes %v", name, resp.Reasons, resp.Taxonomy, resp.Notes)
		}
	}
	stillServes(t, ts)
}

// TestEvaluate_AtTheNestingBoundIsRead is the control: 64 levels are read, and
// the rules decide.
func TestEvaluate_AtTheNestingBoundIsRead(t *testing.T) {
	ts := httptest.NewServer(sharedServer.Handler())
	defer ts.Close()
	at := substitutionsOf(shellparse.MaxNesting)
	for name, c := range map[string]struct{ command, want string }{
		"destructive": {destructiveCommand() + "; " + at, "BLOCK"},
		"harmless":    {at, "AUDIT"},
		"variable":    {"X='" + at + "'; bash -c \"$X\"", "AUDIT"},
	} {
		code, resp := postEval(t, ts, evaluateRequest{Command: c.command})
		if code != http.StatusOK || resp.Decision != c.want || slices.Contains(resp.Rules, shellparse.NestingRuleID) {
			t.Errorf("%s: status %d %s %v; want 200 %s without %s", name, code, resp.Decision, resp.Rules, c.want, shellparse.NestingRuleID)
		}
	}
}

// TestRoutedPowerShell_DeepNesting: PowerShell text keeps its own reader and
// bound, so deep parentheses and blocks are not stopped by this one. These
// rows also have a POSIX reading, and the stricter reading decides: a text
// that is deeply nested shell as well is stopped, as any other rule's BLOCK on
// that reading is.
func TestRoutedPowerShell_DeepNesting(t *testing.T) {
	ts := httptest.NewServer(sharedServer.Handler())
	defer ts.Close()
	open, shut := strings.Repeat("(", 100), strings.Repeat(")", 100)
	for _, key := range []*routeKey{
		{Harness: "claude-code", Tool: "PowerShell", OS: "windows"},
		{Harness: "copilot-cli", Tool: "powershell", OS: "windows"},
	} {
		for _, c := range []struct {
			text string
			stop bool
		}{
			{"Write-Output " + open + "1" + shut, false},
			{"$x = " + open + "1" + shut, false},
			{"[int]" + open + "1" + shut, false},
			{"$x = " + strings.Repeat("[Math]::Abs(", 100) + "1" + shut, false},
			{strings.Repeat("if ($a) { ", 100) + "1" + strings.Repeat(" }", 100), false},
			{"Write-Output " + strings.Repeat("$(", 100) + "1" + shut, true},
		} {
			code, resp := postEval(t, ts, evaluateRequest{Command: c.text, Route: key})
			if stopped := slices.Contains(resp.Rules, shellparse.NestingRuleID); code != http.StatusOK || stopped != c.stop {
				t.Errorf("%s, %.30q: status %d %s %v; want stopped=%v", key.Harness, c.text, code, resp.Decision, resp.Rules, c.stop)
			}
		}
	}
}

// falseBlockBodies are texts full of brackets that are not nested shell: files
// of this repository, and shapes no file here has. Each must hold more than 64
// opening brackets, or the tree is never measured and the row proves nothing.
func falseBlockBodies(t *testing.T) map[string]string {
	t.Helper()
	bodies := map[string]string{
		"nested JSON, 200 deep":        strings.Repeat(`{"a": [`, 100) + "1" + strings.Repeat("]}", 100),
		"nested JSON, spread":          strings.Repeat("{\n  \"a\": [\n", 100) + "1\n" + strings.Repeat("]\n}\n", 100),
		"lisp, 200 deep":               strings.Repeat("(f ", 200) + "x" + strings.Repeat(")", 200),
		"python calls, 200 deep":       "x = " + strings.Repeat("f(", 200) + "1" + strings.Repeat(")", 200),
		"regexes":                      strings.Repeat("re.compile(r'((a|b)[^)]+(')\n", 60),
		"unbalanced brackets":          strings.Repeat("({[ ", 300),
		"closing brackets first":       strings.Repeat(")}] ({[ ", 300),
		"markdown with fences":         strings.Repeat("Use `f(x)` or `[a](b)`:\n```sh\necho $(date) ${x:-y}\n```\n", 60),
		"quoted shell, 200 deep":       strings.Repeat("$(", 200) + "a" + strings.Repeat(")", 200),
		"quoted subshells, unbalanced": strings.Repeat("( ", 200) + "a",
	}
	for _, pattern := range []string{"*.py", "clients/*.py", "clients/*.ps1", "scripts/*.py", "scripts/*.sh", "*.md", "docs/*.md", "docs/architecture/*.js", "docs/architecture/*.html",
		"packs/community/*.yaml", "cmd/shield-server/*.go", "internal/route/*.go", "*.json", "*/testdata/*.json", "*/*/testdata/*.json"} {
		files, err := filepath.Glob(filepath.Join("..", "..", pattern))
		if err != nil {
			t.Fatal(err)
		}
		kept := 0
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil || len(raw) < 2000 || len(raw) > 12_000 || kept == 2 {
				continue
			}
			if body := string(raw); strings.Count(body, "(")+strings.Count(body, "{")+strings.Count(body, "[") > 2*shellparse.MaxNesting {
				bodies[strings.TrimPrefix(f, "../../")] = body
				kept++
			}
		}
	}
	return bodies
}

// TestFalseBlocks_BracketsInQuotedText: code written to a file, passed as an
// argument or read by another program is not nested shell, whatever it holds.
// The expanding heredoc is the shape the shell does read; the file bodies are
// not nested there either.
func TestFalseBlocks_BracketsInQuotedText(t *testing.T) {
	ts := httptest.NewServer(sharedServer.Handler())
	defer ts.Close()
	forms := map[string]func(string) string{
		"quoted heredoc":    func(b string) string { return "cat > out.txt <<'NESTEOF'\n" + b + "\nNESTEOF\n" },
		"single-quoted arg": func(b string) string { return "printf '%s' '" + strings.ReplaceAll(b, "'", `'\''`) + "' > out.txt" },
		"python heredoc":    func(b string) string { return "python3 - <<'NESTEOF'\n" + b + "\nNESTEOF\n" },
		"expanding heredoc": func(b string) string { return "cat > out.txt <<NESTEOF\n" + b + "\nNESTEOF\n" },
	}
	ran := 0
	for name, body := range falseBlockBodies(t) {
		for form, wrap := range forms {
			if form == "expanding heredoc" && strings.HasPrefix(name, "quoted shell") {
				continue // there the shell runs the substitutions
			}
			code, resp := postEval(t, ts, evaluateRequest{Command: wrap(body)})
			ran++
			if code != http.StatusOK || slices.Contains(resp.Rules, shellparse.NestingRuleID) {
				t.Errorf("%s, %s: status %d %s %v", name, form, code, resp.Decision, resp.Rules)
			}
		}
	}
	t.Logf("%d commands", ran)
	if ran < 40 {
		t.Errorf("control: only %d commands ran", ran)
	}
	// Control: the one combination left out above is nested shell.
	_, resp := postEval(t, ts, evaluateRequest{Command: forms["expanding heredoc"](strings.Repeat("$(", 200) + "a" + strings.Repeat(")", 200))})
	if !slices.Contains(resp.Rules, shellparse.NestingRuleID) {
		t.Errorf("control: nested substitutions in an expanding heredoc: %s %v", resp.Decision, resp.Rules)
	}
}
