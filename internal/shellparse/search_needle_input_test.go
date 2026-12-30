package shellparse

import (
	"slices"
	"testing"
)

// TestSearchNeedlesReadingCommandOutput is the truth table for #5502: which
// searches read input a command produced (the needle is returned) and which
// read only literal files or another plain search (nothing returned).
func TestSearchNeedlesReadingCommandOutput(t *testing.T) {
	const n = "'P|Q'"
	rows := []struct {
		name string
		cmd  string
		want bool
	}{
		// Computed input: the needle is returned.
		{"procsubst operand", "grep -E " + n + " <(env)", true},
		{"procsubst redirect", "grep -E " + n + " < <(env)", true},
		{"here-string cmdsubst", `grep -E ` + n + ` <<< "$(env)"`, true},
		{"here-string param", `grep -E ` + n + ` <<< "$x"`, true},
		{"param file operand", `grep -E ` + n + ` "$f"`, true},
		{"cmdsubst file operand", `grep -E ` + n + ` "$(ls)"`, true},
		{"expanding heredoc", "grep -E " + n + " <<EOF\n$(env)\nEOF", true},
		{"subshell piped in", "( env ) | grep -E " + n, true},
		{"group piped in", "{ env; } | grep -E " + n, true},
		{"cat piped in", "cat f | grep -E " + n, true},
		{"pipe into a group around the search", "env | { grep -E " + n + "; }", true},
		{"redirect on a group around the search", "{ grep -E " + n + "; } < <(env)", true},
		{"upstream search reads procsubst", "grep a <(env) | grep -E " + n, true},
		{"upstream search after a cat", "cat f | grep a | grep -E " + n, true},
		{"proc environ operand", "grep -E " + n + " /proc/self/environ", true},
		{"proc environ quoted", `grep -E ` + n + ` "/proc/1/environ"`, true},
		{"proc environ glob", "grep -E " + n + " /proc/*/environ", true},
		{"proc environ uncleaned", "grep -E " + n + " /proc//self/./environ", true},
		{"proc environ redirect", "grep -E " + n + " < /proc/self/environ", true},
		{"rg procsubst", "rg " + n + " <(env)", true},
		{"git pickaxe log", "git log -G" + n, true},
		{"git pickaxe diff no-index", "git diff --no-index -G" + n + " /dev/null <(env)", true},

		// Literal input: nothing returned.
		{"file operand", "grep -E " + n + " notes.txt", false},
		{"no operand", "grep -E " + n, false},
		{"recursive dir", "grep -rnE " + n + " src/", false},
		{"plain search upstream", "grep -- '->' f | grep -E " + n, false},
		{"plain rg upstream", "rg -n x src/ | grep -E " + n, false},
		{"literal here-string", "grep -E " + n + " <<< 'text'", false},
		{"quoted heredoc", "grep -E " + n + " <<'EOF'\n$(env)\nEOF", false},
		{"downstream only", "grep -E " + n + " f | head -5", false},
		{"output to file", "grep -E " + n + " f > hits.txt", false},
		{"cd then search", "cd repo && grep -E " + n + " f", false},
		{"other proc file", "grep -E " + n + " /proc/self/status", false},
		{"not a search", "cat <(env)", false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := SearchNeedlesReadingCommandOutput(r.cmd)
			if r.want != slices.Contains(got, n) {
				t.Errorf("SearchNeedlesReadingCommandOutput(%q) = %q, want needle returned=%v", r.cmd, got, r.want)
			}
			if !r.want && len(got) != 0 {
				t.Errorf("SearchNeedlesReadingCommandOutput(%q) = %q, want none", r.cmd, got)
			}
		})
	}
}
