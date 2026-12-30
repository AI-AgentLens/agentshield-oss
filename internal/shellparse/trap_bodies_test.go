package shellparse

import (
	"slices"
	"testing"
)

// A trap's body is the word the shell sees: quotes removed in every spelling.
// A single quote inside single quotes is the common one, and TestTrapParity
// cannot cover it: it skips the corpus commands that hold one.
func TestLiteralTrapBodies_5547(t *testing.T) {
	for _, tc := range []struct {
		text string
		want []string
	}{
		{`if [ -f x ]; then trap 'echo '\''a b'\''' EXIT; fi`, []string{`echo 'a b'`}},
		{`f() { trap "echo \"\$A\"" TERM; }`, []string{`echo "$A"`}},
		{`trap $'echo \'a\'\n\x65cho b' HUP`, []string{"echo 'a'\necho b"}},
		{`trap echo\ a EXIT; trap ec"ho"' b' TERM`, []string{"echo a", "echo b"}},
		{`x || command -- trap -- 'echo a' EXIT`, []string{"echo a"}},
		{`$(trap 'echo a' EXIT); diff <(trap 'echo b' EXIT) y`, []string{"echo a", "echo b"}},
		{`trap "echo $A" EXIT; trap "$(cat x)" EXIT`, nil}, // the dry run's
		{`trap EXIT; trap; echo trap 'echo a' EXIT; trap '' INT`, nil},
		{`echo 'trap "echo a" EXIT'`, nil},
		{`trap 'echo a' EXIT; if`, nil}, // not a command
	} {
		if got := LiteralTrapBodies(tc.text); !slices.Equal(got, tc.want) {
			t.Errorf("LiteralTrapBodies(%q) = %q; want %q", tc.text, got, tc.want)
		}
	}
}
