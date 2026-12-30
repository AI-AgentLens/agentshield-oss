package shellparse

import (
	"slices"
	"testing"
)

// The parse keeps a compound command's redirect, and one with no command,
// once each, wherever the statement stands (#5255). Subcommands and
// Substitutions show the same body; the redirect is in its Redirects.
func TestParse_CompoundRedirectsAreKept_5255(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string // operator and target, in the order the walk meets them
	}{
		{"a; { b; } < f", []string{"< f"}},
		{"a && { b; } < f", []string{"< f"}},
		{"a || ( b ) > f", []string{"> f"}},
		{"a | while read l; do b; done < f", []string{"< f"}},
		{"a |& { b; } 2> f", []string{"> f"}},
		{"{ b; } < f && a", []string{"< f"}},
		{"{ a; } > f && { b; } > g | { c; } > h", []string{"> f", "> g", "> h"}},
		{"a && ! { b; } < f", []string{"< f"}},
		{"a && time { b; } < f", []string{"< f"}},
		{"a && { b; } < f &", []string{"< f"}},
		{"a && { b && { c; } < f; } > g", []string{"> g", "< f"}},
		{"x() { a && { b; } < f; }", []string{"< f"}},
		{"< f", []string{"< f"}},
		{"a && < f", []string{"< f"}},
		{"a; > f", []string{"> f"}},
		// A plain command's redirect stays on its own segment.
		{"a && b < f", nil},
	} {
		var got []string
		for _, r := range Parse(c.cmd, 2).Redirects {
			got = append(got, r.Op+" "+r.Path)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.cmd, got, c.want)
		}
	}
	for _, cmd := range []string{"echo $(a && { b; } < f)", "bash -c 'a && { b; } < f'"} {
		pc := Parse(cmd, 2)
		if len(pc.Redirects) != 0 || len(pc.Subcommands) != 1 || len(pc.Subcommands[0].Redirects) != 1 {
			t.Errorf("%q: want the one redirect on the body, not on the command: %+v", cmd, pc)
		}
	}
}
