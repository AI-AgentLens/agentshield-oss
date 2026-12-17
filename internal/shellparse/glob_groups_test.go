package shellparse

import (
	"reflect"
	"strings"
	"testing"
)

// #5416: a glob group around literal text matches that text. zsh 5.9 reads
// `(x)` inside a word as a group with no option set; bash 3.2 and 5.3 read
// `@(x)`, `+(x)`, `?(x)`, `*(x)` once `shopt -s extglob` is on.
func TestResolveGlobGroups(t *testing.T) {
	tests := []struct {
		name string
		cmd  string
		want []string
	}{
		{"zsh group", `cat /t/.(kk)/f`, []string{`cat /t/.kk/f`}},
		{"zsh group with branches", `cat /t/.(kk|zz)/f`, []string{`cat /t/.kk/f`, `cat /t/.zz/f`}},
		{"zsh group ending the word", `cat /t/k/(f)`, []string{`cat /t/k/f`}},
		{"zsh group around a brace group with a newline item", "cat /t/({kk,\nzz})/f", []string{`cat /t/kk/f`}},
		{"bash extglob one", `cat /t/.@(kk)/f`, []string{`cat /t/.kk/f`}},
		{"bash extglob one or more", `cat /t/.+(kk)/f`, []string{`cat /t/.kk/f`}},
		{"bash extglob zero or one", `cat /t/.?(kk)/f`, []string{`cat /t/.kk/f`}},
		{"bash extglob zero or more", `cat /t/.*(kk)/f`, []string{`cat /t/.kk/f`}},
		{"bash extglob with branches", `cat /t/@(kk|zz)`, []string{`cat /t/kk`, `cat /t/zz`}},
		{"bash extglob around a brace group with a newline item", "cat /t/@({kk,\nzz})/f", []string{`cat /t/kk/f`}},
		{"zsh and extglob together", `cat /t/.(kk)/@(f)`, []string{`cat /t/.kk/f`}},
		{"two zsh groups", `cat /t/.(kk|zz)/(f|g)`, []string{`cat /t/.kk/f`, `cat /t/.kk/g`, `cat /t/.zz/f`, `cat /t/.zz/g`}},
		{"in a command substitution", `x=$(cat /t/.(kk)/f)`, []string{`x=$(cat /t/.kk/f)`}},
		{"zsh group glued to a quoted part", `cat /t/.'k'(k)/f`, []string{`cat /t/.'k'k/f`}},
		// ${x,,} is bash only: the zsh parser rejects the whole command, and
		// the bash parser's ExtGlob part still resolves.
		{"bash pass when the zsh parser rejects the command", `echo ${x,,} /t/.@(kk)/f`, []string{`echo ${x,,} /t/.kk/f`}},

		// Not a group that names literal text.
		{"negation", `cat /t/.!(kk)/f`, nil},
		{"zsh glob flag", `cat /t/.(#i)KK/f`, nil},
		{"empty branch", `cat /t/.(kk|)/f`, nil},
		{"nested group", `cat /t/.@(k|@(k))/f`, nil},
		{"whitespace, an array", `echo a=(x y)`, nil},
		{"group standing alone", `ls (kk)`, nil},
		{"quoted", `cat '/t/.(kk)/f' "/t/.@(kk)"`, nil},
		{"command and process substitution", `echo $(date) <(ls)`, nil},
		{"function", `f() { echo; }`, nil},
		{"subshell", `(cd /t && ls)`, nil},
		{"arithmetic", `echo $((1+2))`, nil},
		{"heredoc body", "cat <<EOF\n/t/.$x(kk)$y\nEOF", nil},
		{"no parenthesis", `cat /t/kk`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolveGlobGroups(tt.cmd)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ResolveGlobGroups(%q)\n got %q\nwant %q", tt.cmd, got, tt.want)
			}
		})
	}
}

// Bounds as ExpandBraces': four groups, leftmost first.
func TestResolveGlobGroups_Bounded(t *testing.T) {
	group := ` /t/(a|b)`
	got := ResolveGlobGroups("cat" + strings.Repeat(group, 20))
	if len(got) != 16 {
		t.Fatalf("got %d alternatives, want 16 (four groups of two)", len(got))
	}
	if n := strings.Count(got[0], group); n != 20-maxBraceGroups {
		t.Errorf("first alternative %q leaves %d groups unresolved, want %d", got[0], n, 20-maxBraceGroups)
	}
}
