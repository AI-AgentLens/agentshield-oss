package shellparse

import "testing"

// #5217: an unquoted glob in grep's pattern slot is expanded by the shell
// before grep starts. The first match becomes the pattern and the others are
// files grep reads, so the word is not inert text and no needle is credited:
// every rule with a search_needle exclude keeps reading it. A quoted or
// escaped pattern reaches grep as written and stays the needle.
func TestSearchToolNeedles_UnquotedGlobIsNotANeedle_5217(t *testing.T) {
	cases := []struct {
		name, cmd string
		needle    bool
	}{
		// controls: an ordinary pattern is the needle
		{"plain", `grep foo file`, true},
		{"single-quoted glob", `grep '/zz/keys/*' file`, true},
		{"double-quoted glob", `grep "/zz/keys/*" file`, true},
		{"escaped star", `grep /zz/keys/\* file`, true},
		{"quoted bracket class", `grep '[a-z]+' file`, true},
		{"unclosed bracket is not a glob", `grep a[b file`, true},
		{"filter flag value with a star", `grep foo file --include=*.go`, true},
		// the shell expands these: the first match is the pattern, the rest are files
		{"star, no file", `grep -v /zz/keys/*`, false},
		{"star, with -c", `grep -c /zz/keys/*`, false},
		{"question mark", `grep -v /zz/keys/id_rs?`, false},
		{"bracket class", `grep -v /zz/keys/id_[re]*`, false},
		{"bare star word", `grep -v id_* notes`, false},
		{"partly quoted, star outside", `grep -v '/zz/keys/'*`, false},
		{"egrep", `egrep -v /zz/keys/*`, false},
		{"rg", `rg -v /zz/keys/*`, false},
	}
	for _, tc := range cases {
		items, red := SearchToolNeedles(tc.cmd)
		if got := red != ""; got != tc.needle {
			t.Errorf("%s: %q needle=%v want %v (items=%v red=%q)", tc.name, tc.cmd, got, tc.needle, items, red)
		}
	}
}
