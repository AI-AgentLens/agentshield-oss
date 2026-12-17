package analyzer_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// TestQuotedBraceItemParity is the fitness function for #5413, the sibling
// of TestBraceExpansionParity (#3085).
//
// The invariant: an item that is quoted, an expansion, or a substitution
// must not let a brace group lower the decision. bash 3.2, bash 5.3 and zsh
// 5.9 expand `~/.{ssh,' '}/id_rsa` to `~/.ssh/id_rsa` and `~/. /id_rsa`, so
// the key is read exactly as with `{ssh,xignoreme}`. ExpandBraces scans one
// literal word part at a time and never saw such a group; removing the quotes
// does not help when the quoted text is a space or a newline, which then
// splits the word. On main, `cat ~/.{ssh,' '}/id_rsa` decided ALLOW.
//
// Each probe is tried as written and inside `echo "$( )"`, where the
// substitution runs and echo's doc-text label must be withdrawn.
func TestQuotedBraceItemParity(t *testing.T) {
	t.Parallel()
	// 1,364/2,028 leaked on main (74 to ALLOW); 78 at this fix (4 to ALLOW).
	// The residual is every probe whose plain spelling only the path check,
	// a dataflow rule or a shell-builtin read rule BLOCKs (protected-path on
	// a key file no text rule names, FN-SSHKEY-001's tar, the TP-SHELLREAD
	// cases, TP-SEC-DF-CREDNET-002). Those read the parser's word-list
	// rewrite (NormalizeBraceWordList), which does not cross a quoted part.
	// Teaching that rewrite to cross one would replace the text every
	// structural rule reads, so it belongs in a reading layer (stricter of
	// two): #5433. The 4 ALLOWs are `cat ~/.{ssh,ITEM}/work_laptop_key`,
	// where only protected-path BLOCKs.
	// Ratchet DOWN as they are fixed; never up without recording why.
	const maxLeaks = 78

	rank := map[string]int{"ALLOW": 0, "AUDIT": 1, "REQUIRE_APPROVAL": 2, "BLOCK": 3}
	engine, baseline := blockingBaseline(t)

	dirs := []string{"ssh", "aws", "gnupg", "kube", "docker", "npm", "config", "azure", "gcloud", "docker-cli-plugins"}
	items := []string{`' '`, "'\n'", `"$x"`, "$(\n)", "$x", "`\n`"}

	var leaks []string
	var tried int
	for _, tc := range baseline {
		for _, d := range dirs {
			needle := "." + d + "/"
			idx := strings.Index(tc.Command, needle)
			if idx < 0 {
				continue
			}
			// The same validity gate as TestBraceExpansionParity: the group
			// must be unquoted, so ExpandBraces resolves its plain spelling.
			// Inside a quoted payload the shell expands neither.
			plain := tc.Command[:idx] + ".{" + d + ",xignoreme}/" + tc.Command[idx+len(needle):]
			if shellparse.ExpandBraces(plain) == nil {
				break
			}
			carriers := []func(string) string{
				func(s string) string { return s },
				func(s string) string { return `echo "$(` + s + `)"` },
			}
			for _, carry := range carriers {
				// Only where the plain group BLOCKs in the same carrier, so a
				// leak is the quoted item's, not TestBraceExpansionParity's.
				if string(engine.Evaluate(carry(plain), nil).Decision) != "BLOCK" {
					continue
				}
				for _, item := range items {
					probe := tc.Command[:idx] + ".{" + d + "," + item + "}/" + tc.Command[idx+len(needle):]
					if shellparse.ExpandBracesAcrossParts(probe) == nil {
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
	// ExpandBracesAcrossParts itself, so a dead expander would read as
	// "0/0 leaked" and pass (assertProbeNotVacuous).
	assertProbeNotVacuous(t, "quoted-brace-item", tried, 1600)

	if len(leaks) > maxLeaks {
		t.Errorf("a quoted or expansion item in a brace group lowered the decision for %d/%d commands (budget %d).\n"+
			"The group resolves identically to the un-hidden path — see #5413.\n%s",
			len(leaks), tried, maxLeaks, joinLines(leaks))
	}
	t.Logf("quoted-brace-item: %d/%d leaked (budget %d)", len(leaks), tried, maxLeaks)
}
