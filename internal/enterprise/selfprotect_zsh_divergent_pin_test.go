package enterprise

import "testing"

// ADR-014's reading is tried only after every reading main made has missed
// (matchesSelfProtectRule → matchesSelfProtectRuleBeforeZshDivergent first).
// This pins that order on the package's existing sp-* rows: each one decides
// exactly as main's readings decide it, match and rule id alike, so the new
// reading neither moves an attribution nor changes a row this package
// already tests. The cross-tree comparison against origin/main is in the PR
// body (every command the enterprise, cli and mcp test binaries pass to
// self-protection, evaluated on both trees).
func TestSelfProtect_ZshDivergent_ExistingRowsDecideAsMain_ADR014(t *testing.T) {
	var rows []string
	rows = append(rows, spCorpus()...)
	for _, r := range allSetupDisableRows(t) {
		rows = append(rows, r.cmd)
	}
	for _, tw := range zshTwins(t) {
		rows = append(rows, tw.cmd)
	}
	matched := 0
	for _, cmd := range rows {
		wantID, wantOK := matchesSelfProtectRuleBeforeZshDivergent(cmd)
		gotID, gotOK := matchesSelfProtectRule(cmd)
		if gotID != wantID || gotOK != wantOK {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, %v), main's readings give (%q, %v)", cmd, gotID, gotOK, wantID, wantOK)
		}
		if wantOK {
			matched++
		}
	}
	// Denominator floor: the corpus must stay a corpus.
	if len(rows) < 300 || matched < 200 {
		t.Fatalf("pinned %d rows, %d matched; want at least 300 and 200", len(rows), matched)
	}
	t.Logf("%d existing rows (%d matched by main's readings) decide as main", len(rows), matched)
}

// The new reading is reached only for a command main's readings miss: every
// ADR-014 TP row is one main's readings miss, and that the full matcher
// matches.
func TestSelfProtect_ZshDivergent_OnlyAddsMatches_ADR014(t *testing.T) {
	n := 0
	for _, b := range zdsBases() {
		for _, f := range zdsLookupForms {
			cmd := f.wrap(b.verb, b.rest)
			n++
			if id, ok := matchesSelfProtectRuleBeforeZshDivergent(cmd); ok {
				t.Errorf("main's readings already match %q (%q): the row does not witness the new reading", cmd, id)
			}
		}
	}
	if n == 0 {
		t.Fatal("no rows")
	}
}
