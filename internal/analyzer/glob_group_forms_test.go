package analyzer

import "testing"

// #5416: the whole-command forms carry the resolution of a glob group around
// literal text, at the top level and inside an inline-code payload. Pinned
// below the engine, as TestWholeCommandForms_QuotedBraceItems is.
func TestWholeCommandForms_GlobGroups(t *testing.T) {
	tests := []struct{ raw, want string }{
		{"cat /t/.(kk)/f", "cat /t/.kk/f"},
		{"cat /t/.@(kk)/f", "cat /t/.kk/f"},
		{"cat /t/.(zz|kk)/f", "cat /t/.kk/f"},
		{"zsh -c 'cat /t/.(kk)/f'", "cat /t/.kk/f"},
		{"bash <<'EOF'\nshopt -s extglob\ncat /t/.@(kk)/f\nEOF", "shopt -s extglob\ncat /t/.kk/f"},
	}
	for _, tt := range tests {
		forms, _ := buildWholeCommandFormsWithBases(tt.raw, "", "")
		found := false
		for _, f := range forms {
			if f == tt.want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%q: no whole-command form %q among %q", tt.raw, tt.want, forms)
		}
	}
}

// A restricting rule's position exclusion subtracts against a body's glob
// alternative, as the per-statement retry matches it (#4400); an ALLOW
// rule's does not.
func TestRedactedForms_GlobGroupsForRestrictingRulesOnly(t *testing.T) {
	cmd := `echo "$(cat /t/.@(kk)/f)"; ls`
	want := "cat /t/.kk/f"
	has := func(forms []string) bool {
		for _, f := range forms {
			if f == want {
				return true
			}
		}
		return false
	}
	ctx := NewStatementFoldContext(cmd)
	if !has(redactedForms(cmd, ctx.withGroupForms())) {
		t.Errorf("restricting rule: redacted forms of %q lack %q", cmd, want)
	}
	if has(redactedForms(cmd, ctx)) {
		t.Errorf("ALLOW rule: redacted forms of %q gained %q", cmd, want)
	}
}
