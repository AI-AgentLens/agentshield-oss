package analyzer

import "testing"

// #5413: the whole-command forms carry the alternative of a brace group whose
// item is quoted or an expansion, at the top level and inside an inline-code
// payload. Pinned here, below the engine, because the engine's other layers
// mask either loop's loss for some rules: the per-statement retry for
// anchored ones, the dry run for some carriers.
func TestWholeCommandForms_QuotedBraceItems(t *testing.T) {
	tests := []struct{ raw, want string }{
		{"cat /t/{key,' '}/f", "cat /t/key/f"},
		{"cat /t/{key,$x}/f", "cat /t/key/f"},
		{"x=$(cat /t/{key,' '}/f)", "x=$(cat /t/key/f)"},
		{"bash -c \"cat /t/{key,' '}/f\"", "cat /t/key/f"},
		{"eval 'cat /t/{key,\" \"}/f'", "cat /t/key/f"},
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
