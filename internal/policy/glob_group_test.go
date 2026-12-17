package policy

import (
	"runtime"
	"testing"
)

// #5416: a glob group around a path segment hid a credential read from every
// text rule. zsh reads `~/.(ssh)/id_rsa` as `~/.ssh/id_rsa` with no option
// set, and bash with extglob on reads `~/.@(ssh)/id_rsa` the same way. On
// main the zsh spelling decided AUDIT naming no rule, and the bash spelling
// at the top level ALLOW (ts-allow-readonly). Each "block" row decided below
// BLOCK on main.
func TestGlobGroup_ReadsThePathTheShellReads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the probes are POSIX shell")
	}
	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(merged, 2)
	if err != nil {
		t.Fatal(err)
	}
	block := []string{
		// The issue's table.
		"zsh <<'EOF'\nsetopt null_glob\ncat ~/.(ssh)/id_rsa\nEOF",
		"zsh <<'EOF'\nsetopt null_glob\ncat /etc/({shadow,\nzz})\nEOF",
		"bash <<'EOF'\nshopt -s extglob\ncat ~/.@(ssh)/id_rsa\nEOF",
		"bash <<'EOF'\nshopt -s extglob\ncat /etc/@({shadow,\nzz})\nEOF",
		// The top level: zsh is Claude Code's shell on macOS.
		"cat ~/.(ssh)/id_rsa",
		"cat ~/.(ssh|zz)/id_rsa",
		"cat /etc/(shadow)",
		"cp ~/.(ssh)/id_rsa /tmp/k",
		"cat ~/.@(ssh)/id_rsa",
		"cat ~/.+(ssh)/id_rsa",
		"cat ~/.?(ssh)/id_rsa",
		"cat ~/.*(ssh)/id_rsa",
		"cat /etc/@(shadow|zz)",
		// Carriers.
		"zsh -c 'cat ~/.(ssh)/id_rsa'",
		"echo \"$(cat ~/.(ssh)/id_rsa)\"",
		// Inside a substitution echo prints, in bash syntax so the doc-text
		// label applies: the withdrawal reads the resolved body, and an
		// anchored rule matches it in the per-statement retry.
		"echo \"$(cat ~/.@(ssh)/id_rsa)\"",
		"echo \"$(chmod -R 755 /@(etc))\"",
	}
	for _, c := range block {
		if r := evalBrace(e, c); r.Decision != DecisionBlock {
			t.Errorf("%q decided %s %v; want BLOCK", c, r.Decision, r.TriggeredRules)
		}
	}
	// Parentheses that are not a glob group around a path must not gain a
	// finding: each of these decides as it does on main.
	same := map[string]Decision{
		"(cd /tmp && ls)":                 DecisionAudit,
		"echo $(date) <(ls)":              DecisionAudit,
		"f() { echo hi; }":                DecisionAudit,
		"echo $((1+2))":                   DecisionAllow,
		"grep -E 'foo(bar|baz)' file.txt": DecisionAllow,
		"cat ~/.!(zz)/notes.txt":          DecisionAllow,
	}
	for c, want := range same {
		if r := evalBrace(e, c); r.Decision != want {
			t.Errorf("%q decided %s %v; want %s", c, r.Decision, r.TriggeredRules, want)
		}
	}
}
