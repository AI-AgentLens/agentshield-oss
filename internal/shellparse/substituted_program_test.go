package shellparse

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The program a shell gets from `$(cat <<'E' … E)` is the here-document, put
// where the substitution stands; a word with one unknown part is no program
// (#5590). zz is no program anywhere.
func TestSubstitutedPrograms(t *testing.T) {
	hd := "$(cat <<'E'\nzz one\nzz two\nE\n)"
	for _, tc := range []struct{ name, cmd, want string }{
		{"bash -c", `bash -c "` + hd + `"`, "zz one\nzz two"},
		{"sh -ec", `sh -ec "` + hd + `"`, "zz one\nzz two"},
		{"a path, behind sudo", `sudo -u root /bin/zsh -c "` + hd + `"`, "zz one\nzz two"},
		{"options before -c", `bash --norc -c "` + hd + `"`, "zz one\nzz two"},
		{"eval", `eval "` + hd + `"`, "zz one\nzz two"},
		{"eval --", `eval -- "` + hd + `"`, "zz one\nzz two"},
		{"eval joins its arguments", `eval zz "` + hd + `"`, "zz zz one\nzz two"},
		{"eval, unquoted: lines become words", "eval " + hd, "zz one zz two"},
		{"backquotes", "eval \"`cat <<'E'\nzz one\nE\n`\"", "zz one"},
		{"bare delimiter", "eval \"$(cat <<E\nzz \\$x\nE\n)\"", "zz $x"},
		{"quoted delimiter keeps the dollar", "eval \"$(cat <<'E'\nzz $x\nE\n)\"", "zz $x"},
		{"text around it", `bash -c "set -e; ` + hd + ` && zz \"three\""`, "set -e; zz one\nzz two && zz \"three\""},
		{"as data of the program", `bash -c "echo '` + hd + `'"`, "echo 'zz one\nzz two'"},
		{"cat -", "eval \"$(cat - <<'E'\nzz one\nE\n)\"", "zz one"},
		{"through a variable", "V=" + hd + "\neval \"$V\"", "zz one\nzz two"},
		{"through a quoted assignment", "V=\"" + hd + "\"; bash -c \"${V}\"", "zz one\nzz two"},
		{"through export", "export V=" + hd + "\neval \"$V\"", "zz one\nzz two"},
		{"through two variables", "V=" + hd + "\nW=\"$V\"\neval \"$W\"", "zz one\nzz two"},
		{"beside a known variable", "A='set -e'\nV=" + hd + "\neval \"$A; $V\"", "set -e; zz one\nzz two"},
		{"assigned again after the use", "V=" + hd + "\neval \"$V\"\nV=done", "zz one\nzz two"},
		{"assigned before the here-document", "V=x\nV=" + hd + "\neval \"$V\"", "zz one\nzz two"},

		// No program, or none that is known.
		{"printed", `echo "` + hd + `"`, ""},
		{"a message", `git commit -m "` + hd + `"`, ""},
		{"assigned again before the use", "V=" + hd + "\nV=ls\neval \"$V\"", ""},
		{"appended to", "V=" + hd + "\nV+=x\neval \"$V\"", ""},
		{"a known variable appended to", "A=x\nA+=y\nV=" + hd + "\neval \"$A; $V\"", ""},
		{"an escape outside quotes", `eval zz\ "` + hd + `"`, ""},
		{"an ANSI-C string beside it", `eval $'zz\t'"` + hd + `"`, ""},
		{"never run", "V=" + hd + "\necho \"$V\"", ""},
		{"the shell expands something in it", "eval \"$(cat <<E\nzz $x\nE\n)\"", ""},
		{"an unknown variable beside it", `bash -c "$X; ` + hd + `"`, ""},
		{"another substitution beside it", `bash -c "$(date) ` + hd + `"`, ""},
		{"changed by a pipe", "eval \"$(cat <<'E' | tr a b\nzz one\nE\n)\"", ""},
		{"cat's stdout sent away", "eval \"$(cat <<'E' >f\nzz one\nE\n)\"", ""},
		{"cat reads a file", "eval \"$(cat f <<'E'\nzz one\nE\n)\"", ""},
		{"cat -n", "eval \"$(cat -n <<'E'\nzz one\nE\n)\"", ""},
		{"echo does not print its stdin", "eval \"$(echo hi <<'E'\nzz one\nE\n)\"", ""},
		{"two statements", "eval \"$(cat <<'E'; date\nzz one\nE\n)\"", ""},
		{"a changed value", "V=" + hd + "\neval \"${V%x}\"", ""},
		{"python's program is not shell text", `python3 -c "` + hd + `"`, ""},
		{"a script file, not -c", `bash x.sh -c "` + hd + `"`, ""},
		{"no here-document: the dry run reads it", `bash -c "$(echo zz)"`, ""},
		{"does not parse", `eval "` + hd + `" )`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			if got, _ := ShellPrograms(tc.cmd); !slices.Equal(got, want) {
				t.Errorf("ShellPrograms(%q)\n got %q\nwant %q", tc.cmd, got, want)
			}
		})
	}
}

// A here-document costs its length once and can be used many times: what is
// built is bounded, and so is the number of programs.
func TestSubstitutedPrograms_IsBounded(t *testing.T) {
	v := "V=$(cat <<'E'\n" + strings.Repeat("zz", 5000) + "\nE\n)\n"
	if got, _ := ShellPrograms(v + `eval "` + strings.Repeat("$V", 7) + `"`); len(got) != 0 {
		t.Errorf("70,000 bytes were built: %d program(s)", len(got))
	}
	if got, _ := ShellPrograms(v + `eval "` + strings.Repeat("$V", 6) + `"`); len(got) != 1 {
		t.Errorf("60,000 bytes: %d programs, want 1", len(got))
	}
	var many strings.Builder
	for i := range 50 {
		fmt.Fprintf(&many, "eval \"$V zz %d\"\n", i)
	}
	if got, _ := ShellPrograms(v + many.String()); len(got) != maxSubstitutedPrograms {
		t.Errorf("50 programs: %d returned, want %d", len(got), maxSubstitutedPrograms)
	}
}

// Variables that hold nothing build no bytes, so the words read are counted:
// without that, these four lines read a billion.
func TestSubstitutedPrograms_EmptyVariablesAreBounded(t *testing.T) {
	cmd := "A=''\n"
	for _, v := range []string{"BA", "CB", "DC"} {
		cmd += v[:1] + `="` + strings.Repeat("$"+v[1:], 1000) + "\"\n"
	}
	cmd += "eval \"$D$(cat <<'E'\nzz one\nE\n)\""
	start := time.Now()
	if got, _ := ShellPrograms(cmd); len(got) != 0 {
		t.Errorf("read %d program(s) past the bound", len(got))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s", d)
	}
}

// A program that is written out is returned too, on its own list, wherever the
// call stands (#5555).
func TestShellPrograms_Literal(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		want      []string
	}{
		{"in a branch", `if [ -n "$CI" ]; then bash -c 'zz one'; fi`, []string{"zz one"}},
		{"in a function nothing calls", `f() { sudo sh -c "zz one"; }`, []string{"zz one"}},
		{"eval joins its arguments", `false && eval zz 'one two'`, []string{"zz one two"}},
		{"through a variable", "V='zz one'\n[ -n \"$CI\" ] && eval \"$V\"", []string{"zz one"}},
		{"the same program twice is one", "bash -c 'zz one'\nsh -c 'zz one'\nbash -c 'zz two'", []string{"zz one", "zz two"}},

		{"command eval", `command eval 'zz one'`, []string{"zz one"}},

		{"sudo finds no program named eval", `sudo eval 'zz one'`, nil},
		{"nor does env", `env A=1 eval 'zz one'`, nil},
		{"a file of the project", `sudo ./bash -c 'zz one'`, nil},
		{"an argument of the program", `bash -c "$P" _ 'zz one'`, nil},
		{"printed", `if [ -n "$CI" ]; then echo 'zz one'; fi`, nil},
		{"a script file", `bash run.sh -c 'zz one'`, nil},
		{"one unknown part", `bash -c "zz one $X"`, nil},
		{"another program's -c", `python3 -c 'zz one'`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			substituted, literal := ShellPrograms(tc.cmd)
			if !slices.Equal(literal, tc.want) || len(substituted) != 0 {
				t.Errorf("ShellPrograms(%q)\n got %q, %q\nwant none, %q", tc.cmd, substituted, literal, tc.want)
			}
		})
	}
	var many strings.Builder
	for i := range 200 {
		fmt.Fprintf(&many, "bash -c 'zz %d'\n", i)
	}
	if _, literal := ShellPrograms(many.String()); len(literal) != maxLiteralPrograms {
		t.Errorf("200 programs: %d returned, want %d", len(literal), maxLiteralPrograms)
	}
}
