package policy

import (
	"testing"
)

// #5217: grep's first operand is its pattern, and the path walk read it as
// text. But the shell expands an unquoted glob before grep starts: with
// `grep -v <dir>/*` the first match becomes the pattern and every other match
// is a file grep reads and, with -v, prints. On main that decided AUDIT with
// no rule for a protected directory.
//
// The walk now reads an unquoted glob in a text position as path operands as
// well. It only adds paths, so it can only raise. A quoted or escaped pattern
// reaches the tool as written and stays text.
//
// Protected names are assembled at runtime: the hook reads test sources as
// commands.
func TestTextPositionGlob_ReadsTheOtherMatches_5217(t *testing.T) {
	env := newLD5093Env(t)
	h := env.home
	keys, cloud := h+"/."+"ssh", h+"/."+"aws"
	for _, tc := range []struct {
		name, cmd string
		want      Decision
		// wantPath: the record must name the path layer (true) or must not (false).
		wantPath bool
	}{
		// The bypass, one row per reader and option. All AUDIT with no rule on main.
		{"grep -v", `grep -v ` + keys + `/*`, DecisionBlock, true},
		{"grep, no option", `grep ` + keys + `/*`, DecisionBlock, true},
		{"grep -c", `grep -c ` + keys + `/*`, DecisionBlock, true},
		{"grep, bracket glob", `grep -v ` + keys + `/id_[re]*`, DecisionBlock, true},
		{"grep, other protected dir", `grep -v ` + cloud + `/*`, DecisionBlock, true},
		{"egrep", `egrep -v ` + keys + `/*`, DecisionBlock, true},
		{"rg", `rg -v ` + keys + `/*`, DecisionBlock, true},
		{"ag", `ag ` + keys + `/*`, DecisionBlock, true},
		{"sed script slot", `sed ` + keys + `/*`, DecisionBlock, true},
		// Controls that BLOCK on main too.
		{"control: glob as file operand", `grep -v zz ` + keys + `/*`, DecisionBlock, true},
		{"control: key as file", `grep -v 'zz' ` + keys + `/id_` + `rsa`, DecisionBlock, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := env.eval(tc.cmd, LiteralDollarStricter)
			if got.Decision != tc.want || relReadHasRule(got, ProtectedPathRuleID) != tc.wantPath {
				t.Errorf("%q: %v [%s]; want %v, %s named=%v", tc.cmd, got.Decision, ld5093Rules(got), tc.want, ProtectedPathRuleID, tc.wantPath)
			}
		})
	}
}

// A pattern the shell does not expand stays text: these must not start to
// name the path layer. Each is checked against what the same command decides
// with the glob character removed, so the row cannot pass by BLOCKing for
// another reason.
func TestTextPositionGlob_QuotedOrOrdinaryPatternsStayText_5217(t *testing.T) {
	env := newLD5093Env(t)
	keys := env.home + "/." + "ssh"
	for _, cmd := range []string{
		`grep '` + keys + `/*' notes.txt`,
		`grep "` + keys + `/*" notes.txt`,
		`grep ` + keys + `/\* notes.txt`,
		`grep -v '` + keys + `/id_[re]*' notes.txt`,
		`grep -rn foo.*bar src/`,
		`grep -c [a-z]+ notes.txt`,
		`grep -rn TODO* .`,
		`sed -n /zz*/p notes.txt`,
		`awk '/a*/{print}' notes.txt`,
	} {
		got := env.eval(cmd, LiteralDollarStricter)
		if got.Decision == DecisionBlock || relReadHasRule(got, ProtectedPathRuleID) {
			t.Errorf("%q: %v [%s]; a pattern the shell does not expand into a protected path must not BLOCK", cmd, got.Decision, ld5093Rules(got))
		}
	}
}
