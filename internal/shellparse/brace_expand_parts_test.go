package shellparse

import (
	"reflect"
	"strings"
	"testing"
)

// #5413: a brace group whose braces and commas are unquoted but whose items
// hold a quoted part or an expansion. bash 3.2, bash 5.3 and zsh 5.9 expand
// every "want" row below the same way (checked with printf on /tmp paths).
func TestExpandBracesAcrossParts(t *testing.T) {
	tests := []struct {
		name string
		cmd  string
		want []string
	}{
		{"single-quoted space item", `cat ~/.{ssh,' '}/id_rsa`,
			[]string{`cat ~/.ssh/id_rsa`, `cat ~/.' '/id_rsa`}},
		{"single-quoted newline item", "cat /etc/{shadow,'\n'}",
			[]string{`cat /etc/shadow`, "cat /etc/'\n'"}},
		{"double-quoted expansion item", `cat /t/{a,"$x"}/k`,
			[]string{`cat /t/a/k`, `cat /t/"$x"/k`}},
		{"bare expansion item", `cat /t/{a,$x}/k`,
			[]string{`cat /t/a/k`, `cat /t/$x/k`}},
		{"braced expansion item", `cat /t/{a,${x}}/k`,
			[]string{`cat /t/a/k`, `cat /t/${x}/k`}},
		{"command substitution item over a newline", "cat /t/{a,$(\n)}/k",
			[]string{`cat /t/a/k`, "cat /t/$(\n)/k"}},
		{"backtick item", "cat /t/{a,`echo q`}/k",
			[]string{`cat /t/a/k`, "cat /t/`echo q`/k"}},
		{"quoted first item", `cat ~/.{'ssh',zz}/id_rsa`,
			[]string{`cat ~/.'ssh'/id_rsa`, `cat ~/.zz/id_rsa`}},
		// A comma inside quotes, inside ${...}, or escaped is item text.
		{"quoted comma", `cat /t/{a,'b,c'}/k`,
			[]string{`cat /t/a/k`, `cat /t/'b,c'/k`}},
		{"comma inside a parameter expansion", `cat /t/{a,${x:-b,c}}/k`,
			[]string{`cat /t/a/k`, `cat /t/${x:-b,c}/k`}},
		{"escaped comma", `cat /t/{a,\,' '}/k`,
			[]string{`cat /t/a/k`, `cat /t/\,' '/k`}},
		{"quoted closing brace", `cat /t/{a,'}'}/k`,
			[]string{`cat /t/a/k`, `cat /t/'}'/k`}},
		{"inside a command substitution", `x=$(cat /t/{a,' '}/k)`,
			[]string{`x=$(cat /t/a/k)`, `x=$(cat /t/' '/k)`}},
		{"in a command substitution of a heredoc body, which runs",
			"cat <<EOF\n$(cat /t/{a,' '}/k)\nEOF",
			[]string{"cat <<EOF\n$(cat /t/a/k)\nEOF", "cat <<EOF\n$(cat /t/' '/k)\nEOF"}},
		// A group inside another group's item: the inner one is resolved,
		// the outer one dropped, so no text is spliced into text.
		{"nested in a substitution item", `echo {a,$(cat /t/{b,' '}/k)}`,
			[]string{`echo {a,$(cat /t/b/k)}`, `echo {a,$(cat /t/' '/k)}`}},

		// ExpandBraces' groups: inside one literal part.
		{"plain group is ExpandBraces'", `cat ~/.{ssh,zz}/id_rsa`, nil},
		{"plain group beside a quoted word", `cat ~/.{ssh,zz}/id_rsa ' '`, nil},
		{"plain group in a word that also has a quoted part", `cat ~/.{ssh,zz}/id_rsa' '`, nil},
		// Not brace expansion at all.
		{"double-quoted group", `echo "{a,b}"`, nil},
		{"single-quoted braces around a quoted item", `echo '{a,'b'}'`, nil},
		{"quoted glob group", `find . -name '*.{js,ts}'`, nil},
		{"no comma", `cat /t/{a' '}/k`, nil},
		{"empty item, as in ExpandBraces", `cat /t/{a,,' '}/k`, nil},
		{"heredoc body", "cat <<EOF\n{\"a\": $x, \"b\": 1}\nEOF", nil},
		{"unparseable", `cat /t/{a,'`, nil},
		{"no brace", `cat ' '`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExpandBracesAcrossParts(tt.cmd)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ExpandBracesAcrossParts(%q)\n got %q\nwant %q", tt.cmd, got, tt.want)
			}
		})
	}
}

// The bounds are ExpandBraces': four groups, leftmost first, and at most 64
// alternatives. Twenty two-item groups would be 2^20 alternatives; four
// resolved groups are 16.
func TestExpandBracesAcrossParts_Bounded(t *testing.T) {
	group := ` /t/{a,' '}`
	cmd := "cat" + strings.Repeat(group, 20)
	got := ExpandBracesAcrossParts(cmd)
	if len(got) != 16 {
		t.Fatalf("got %d alternatives, want 16 (four groups of two)", len(got))
	}
	if !strings.HasPrefix(got[0], "cat /t/a /t/a /t/a /t/a /t/{") {
		t.Errorf("first alternative %q does not resolve exactly the four leftmost groups", got[0])
	}
	if n := strings.Count(got[0], group); n != 20-maxBraceGroups {
		t.Errorf("first alternative leaves %d groups unresolved, want %d", n, 20-maxBraceGroups)
	}
}

// ExpandBraces is unchanged by the helper it now shares (braceAlternatives).
func TestExpandBraces_UnchangedBySharedHelper(t *testing.T) {
	got := ExpandBraces(`cat ~/.{ssh,x}/{id_rsa,x2}`)
	want := []string{`cat ~/.ssh/id_rsa`, `cat ~/.ssh/x2`, `cat ~/.x/id_rsa`, `cat ~/.x/x2`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
