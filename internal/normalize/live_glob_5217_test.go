package normalize

import "testing"

// #5217: hasLiveGlob decides whether the shell would expand a word written in
// a text position (grep's pattern slot), which makes the word path operands.
func TestHasLiveGlob_5217(t *testing.T) {
	for word, want := range map[string]bool{
		`foo`:            false,
		`/zz/keys/*`:     true,
		`/zz/keys/id_?`:  true,
		`/zz/k/id_[re]x`: true,
		`a[b`:            false, // no closing bracket: not a glob
		`a]b[`:           false,
		`'/zz/keys/*'`:   false,
		`"/zz/keys/*"`:   false,
		`/zz/keys/\*`:    false,
		`'/zz/keys/'*`:   true, // the star is outside the quotes
		`"a"?`:           true,
		`"it's"*`:        true,
		`'a"b'[c]`:       true,
		`"\"*"`:          false, // an escaped quote does not close the string
		`\[a\]`:          false,
		``:               false,
	} {
		if got := hasLiveGlob(word); got != want {
			t.Errorf("hasLiveGlob(%q) = %v; want %v", word, got, want)
		}
	}
}
