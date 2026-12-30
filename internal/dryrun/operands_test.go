package dryrun

import (
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func skipOperandsOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364)")
	}
}

// TestOperands is what the operand run returns: the commands whose arguments it
// computed, written so that the parser reads the same words.
func TestOperands(t *testing.T) {
	skipOperandsOnWindows(t)
	for _, c := range []struct {
		name, script string
		want         []string
	}{
		{"nothing computed", `tool /a -b 'c d'; tool "e"`, nil},
		{"no argument", `F=a; $F`, nil},
		{"assignment", `F=/a; tool -k "$F" 'c d'`, []string{`tool -k /a 'c d'`}},
		{"loop, each value once", `for f in a b a; do tool "$f"; done`, []string{`tool a`, `tool b`}},
		{"value with a space", `F='a b'; tool "$F"`, []string{`tool 'a b'`}},
		{"option with a value", `F='*.x y'; tool --exclude="$F" -k"$F"`, []string{`tool --exclude='*.x y' -k'*.x y'`}},
		{"home", `tool "$HOME/a b" ~/c`, []string{`tool ~/'a b' ~/c`}},
		{"unset", `tool "$OUT/a"`, []string{`tool "${1}/a"`}},
		{"unset, one branch sets it", `true || OUT=x; tool "$OUT/a"`, []string{`tool "${1}/a"`}},
		{"unset, empty default", `tool "${OUT:-}/a"`, []string{`tool "${1}/a"`}},
		{"unset, default", `tool "${OUT:-/b}/a"`, []string{`tool /b/a`}},
		{"set to nothing", `OUT=; tool "$OUT/a"`, []string{`tool /a`}},
		{"unknown beside special characters", "F='$x`y\"'; tool \"$OUT$F\"", []string{"tool \"${1}\\$x\\`y\\\"\""}},
		{"program's output", `F=$(mktemp); tool "$F"`, []string{`tool "${1}"`}},
		{"file test", `F=/a; [ -s "$F" ] && tool "$F"`, []string{`tool /a`}},
		{"nested shell's parameter", `bash -c 'tool "$2"' _ x`, []string{`tool "${1}"`}},
		{"printed or tested", `F=/a; echo "$F"; printf %s "$F"; test "$F" = b; tool "$F"`, []string{`tool /a`}},
		{"wrapped", `F=/a; sudo -u "$U" tool "$F"`, []string{`sudo -u "${1}" tool /a`}},
		{"quoted name", `F=/a; "to"ol "$F"; ~/bin/tool "$F"`, []string{`tool /a`, `~/bin/tool /a`}},
		{"name computed", `T=tool; F=/a; "$T" "$F"; sudo "$T" "$F"; $HOME/bin/tool "$F"`, nil},
		{"name with a space", `P='a b'; "$P" x`, nil},
		{"assignment as a name", `P='A=1'; "$P" x`, nil},
		{"up to the stop", `F=/a; tool "$F"; while :; do :; done; tool "$F" b`, []string{`tool /a`}},
	} {
		got, _ := Operands(c.script, "/w")
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestOperands_Bounds: a run returns at most MaxOperandCommands commands of
// MaxOperandBytes in all.
func TestOperands_Bounds(t *testing.T) {
	skipOperandsOnWindows(t)
	size := func(lines []string) (n int) {
		for _, l := range lines {
			n += len(l)
		}
		return n
	}
	var many strings.Builder
	for i := range MaxOperandCommands + 50 {
		fmt.Fprintf(&many, "echo $(tool \"$F\" %d)\n", i)
	}
	if got, stop := Operands("F=a\n"+many.String(), "/"); len(got) > MaxOperandCommands || len(got) < 100 {
		t.Errorf("%d commands (stop %q), want at most %d and at least 100", len(got), stop, MaxOperandCommands)
	}
	big := `F=` + strings.Repeat("x", 10<<10) + "\n" + strings.Repeat("tool \"$F\" \"$F\" $((i++))\n", 10)
	if got, stop := Operands("i=0\n"+big, "/"); size(got) > MaxOperandBytes || len(got) != 3 {
		t.Errorf("%d commands of %d bytes (stop %q), want 3 and at most %d bytes", len(got), size(got), stop, MaxOperandBytes)
	}
}

// TestOperands_RunIsUnchanged: what an operand run takes for granted is its
// own. Run reads an unset variable as empty and a path as a directory, and its
// result holds no operands.
func TestOperands_RunIsUnchanged(t *testing.T) {
	skipOperandsOnWindows(t)
	for script, texts := range map[string][]string{
		`echo "x$OUT" | bash`:            {"x"},
		`[ -f /a ] && echo x | bash`:     nil,
		`[[ -s /a ]] || echo y | bash`:   {"y"},
		`bash -c 'echo "z$1" | sh' _ ab`: {`echo "z$1" | sh`, "z"},
	} {
		before := Run(script, "/w")
		Operands(script, "/w")
		after := Run(script, "/w")
		var got []string
		for _, x := range before.Texts {
			got = append(got, strings.TrimSpace(x.Text))
		}
		if !slices.Equal(got, texts) || before.operands != nil || !reflect.DeepEqual(before.Texts, after.Texts) {
			t.Errorf("%s: texts %q, want %q; operands %q", script, got, texts, before.operands)
		}
	}
}
