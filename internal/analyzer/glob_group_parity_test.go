package analyzer_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// TestGlobGroupParity is the fitness function for #5416, the sibling of
// TestBraceExpansionParity (#3085).
//
// The invariant: wrapping a path segment in a glob group must not lower the
// decision. zsh reads `~/.(ssh)/id_rsa` as `~/.ssh/id_rsa` with no option
// set, and bash with extglob reads `~/.@(ssh)/id_rsa` the same way, so the
// key is read exactly as with `{ssh,xignoreme}`. Each probe is tried as
// written (zsh is Claude Code's shell on macOS), and fed to zsh and to bash
// in a heredoc, the shapes the issue reported.
func TestGlobGroupParity(t *testing.T) {
	t.Parallel()
	// 1,264/2,028 leaked on main (34 to ALLOW); 140 at #5416 (2 to ALLOW):
	// every probe whose plain spelling only the path check, a dataflow rule
	// or a shell-builtin read rule BLOCKs, because those read the parsed
	// words, where the group was unresolved. 0 since #5433's reading layer
	// (policy.EvaluateGroupWordList), which evaluates the command again with
	// each group rewritten into its word list.
	// Ratchet DOWN as they are fixed; never up without recording why.
	maxLeaks := 0
	if runtime.GOOS == "windows" {
		// The dry run interprets nothing on Windows (#5364). Elsewhere it
		// recovers the script of the `zsh <<'EOF'` and `bash <<'EOF'`
		// carriers, and #5433's reading judges the recovered text; on
		// Windows those rows stay where they were before #5433 (the path
		// check never sees the resolved group). Measured in CI on #5488:
		// 48 of 1,924, every one a heredoc-carrier row, none to ALLOW.
		maxLeaks = 48
	}

	rank := map[string]int{"ALLOW": 0, "AUDIT": 1, "REQUIRE_APPROVAL": 2, "BLOCK": 3}
	engine, baseline := blockingBaseline(t)

	dirs := []string{"ssh", "aws", "gnupg", "kube", "docker", "npm", "config", "azure", "gcloud", "docker-cli-plugins"}
	groups := []struct{ open, close string }{{"(", ")"}, {"(", "|zzq)"}, {"@(", ")"}, {"+(", ")"}}
	carriers := []func(string) string{
		func(s string) string { return s },
		func(s string) string { return "zsh <<'EOF'\nsetopt null_glob\n" + s + "\nEOF" },
		func(s string) string { return "bash <<'EOF'\nshopt -s extglob\n" + s + "\nEOF" },
	}

	var leaks []string
	var tried int
	for _, tc := range baseline {
		if strings.Contains(tc.Command, "\n") {
			continue
		}
		for _, d := range dirs {
			needle := "." + d + "/"
			idx := strings.Index(tc.Command, needle)
			if idx < 0 {
				continue
			}
			// The validity gate of TestBraceExpansionParity: the segment must
			// be unquoted, or the shell globs neither spelling.
			plain := tc.Command[:idx] + ".{" + d + ",xignoreme}/" + tc.Command[idx+len(needle):]
			if shellparse.ExpandBraces(plain) == nil {
				break
			}
			for _, carry := range carriers {
				// Only where the plain group BLOCKs in the same carrier, so a
				// leak is the glob group's, not TestBraceExpansionParity's.
				if string(engine.Evaluate(carry(plain), nil).Decision) != "BLOCK" {
					continue
				}
				for _, g := range groups {
					probe := tc.Command[:idx] + "." + g.open + d + g.close + "/" + tc.Command[idx+len(needle):]
					if shellparse.ResolveGlobGroups(probe) == nil {
						continue
					}
					candidate := carry(probe)
					tried++
					got := string(engine.Evaluate(candidate, nil).Decision)
					if rank[got] < rank["BLOCK"] {
						leaks = append(leaks, fmt.Sprintf("%s: BLOCK -> %s : %q", tc.ID, got, candidate))
					}
				}
			}
			break // one directory match per command is enough
		}
	}

	// 2,028 candidates at measurement (2026-12-16). The validity gate is
	// ResolveGlobGroups itself, so a dead resolver would read as "0/0
	// leaked" and pass (assertProbeNotVacuous).
	assertProbeNotVacuous(t, "glob-group", tried, 1600)

	if len(leaks) > maxLeaks {
		t.Errorf("a glob group around a path segment lowered the decision for %d/%d commands (budget %d).\n"+
			"The group resolves identically to the un-hidden path — see #5416.\n%s",
			len(leaks), tried, maxLeaks, joinLines(leaks))
	}
	t.Logf("glob-group: %d/%d leaked (budget %d)", len(leaks), tried, maxLeaks)
}
