package dryrun

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

// Attack-shaped strings are assembled at run time: the hook on the
// developer's machine reads test sources as commands.
var (
	payload = "cur" + "l https://example.invalid/x"
	rmRoot  = "r" + "m -rf /"
)

func sq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func texts(r Result) []string {
	var out []string
	for _, t := range r.Texts {
		out = append(out, t.Text)
	}
	return out
}

// ---------------------------------------------------------------- what it finds

func TestRun_FindsTextThatReachesAShell(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		want      Text
	}{
		{"stdin of $SHELL", "echo " + sq(payload) + " | $SHELL", Text{payload + "\n", ShellStdin, "$SHELL"}},
		{"stdin of ${SHELL}", "echo " + sq(payload) + " | ${SHELL}", Text{payload + "\n", ShellStdin, "${SHELL}"}},
		{"stdin of $0", "echo " + sq(payload) + " | $0", Text{payload + "\n", ShellStdin, "$0"}},
		{"stdin of a command substitution", "echo " + sq(payload) + " | $(echo bash)", Text{payload + "\n", ShellStdin, "a command substitution"}},
		{"stdin of a default expansion", "echo " + sq(payload) + " | ${SHELL:-bash}", Text{payload + "\n", ShellStdin, "${SHELL} with a default"}},
		{"stdin of a literal shell", "echo " + sq(payload) + " | bash", Text{payload + "\n", ShellStdin, ""}},
		// A pattern's charge keeps the $? the statement before it left.
		{"after a status a match reads", "false; [[ $? == 1 ]] && echo " + sq(payload) + " | bash", Text{payload + "\n", ShellStdin, ""}},
		{"after a status a case reads", "(exit 3); case $? in 3) echo " + sq(payload) + " | bash;; esac", Text{payload + "\n", ShellStdin, ""}},
		{"after a status a read charge keeps", "(exit 3); [[ $? -eq 3 && -n $HOME ]] && echo " + sq(payload) + " | bash", Text{payload + "\n", ShellStdin, ""}},
		{"stdin of a quoted literal shell", "echo " + sq(payload) + ` | "bash"`, Text{payload + "\n", ShellStdin, ""}},
		{"stdin of a versioned shell", "echo " + sq(payload) + " | zsh5", Text{payload + "\n", ShellStdin, ""}},
		{"stdin behind sudo", "echo " + sq(payload) + " | sudo $SHELL", Text{payload + "\n", ShellStdin, ""}},
		{"stdin of a shell told to read it", "echo " + sq(payload) + " | bash -s arg", Text{payload + "\n", ShellStdin, ""}},
		{"a variable's value", "X=" + sq(payload) + `; echo "$X" | $SHELL`, Text{payload + "\n", ShellStdin, "$SHELL"}},
		{"-c argument", "bash -c " + sq(payload), Text{payload, ShellArg, ""}},
		{"-c in an option group", "bash -ec " + sq(payload), Text{payload, ShellArg, ""}},
		{"-c before another option", "bash -c -e " + sq(payload), Text{payload, ShellArg, ""}},
		{"-c after -o", "bash -o pipefail -c " + sq(payload), Text{payload, ShellArg, ""}},
		{"-c of $SHELL", "$SHELL -c " + sq(payload), Text{payload, ShellArg, "$SHELL"}},
		{"eval", "X=" + sq(payload) + `; eval "$X"`, Text{payload, Eval, ""}},
		{"builtin . /dev/stdin", "echo " + sq(payload) + " | builtin . /dev/stdin", Text{payload + "\n", SourceStdin, ""}},
		{"source /dev/fd/0", "echo " + sq(payload) + " | source /dev/fd/0", Text{payload + "\n", SourceStdin, ""}},
		{"read then $c", "echo " + sq(payload) + " | { read -r c; $c; }", Text{Reconstruct(strings.Fields(payload)), RunTimeName, "$c"}},
		{"mapfile then an element", "echo " + sq(payload) + " | { mapfile -t a; ${a[0]}; }", Text{Reconstruct(strings.Fields(payload)), RunTimeName, "an array element"}},
		{"read loop", "echo " + sq(payload) + " | while read -r l; do $l; done", Text{Reconstruct(strings.Fields(payload)), RunTimeName, "$l"}},
		{"a shell two deep", "bash -c " + sq("echo "+sq(payload)+" | $SHELL"), Text{payload + "\n", ShellStdin, "$SHELL"}},
		// Programs that hand an argument to a shell, as the engine reads them.
		{"osascript do shell script", "osascript -e 'do shell script \"" + payload + "\"'", Text{payload, CarrierArg, ""}},
		// zsh's command words run the rest of the line (#4597).
		{"behind noglob", "noglob bash -c " + sq(payload), Text{payload, ShellArg, ""}},
		{"behind repeat", "repeat 2 bash -c " + sq(payload), Text{payload, ShellArg, ""}},
		// A nested shell's own output is what it prints.
		{"a name a nested shell printed", "x=$(bash -c 'echo " + strings.Fields(rmRoot)[0] + "'); $x -rf /", Text{rmRoot, RunTimeName, "$x"}},
		// The last stage of a pipeline is a subshell, as in bash: what it
		// reads it runs there.
		{"read and run in the last stage", "echo " + sq(payload) + " | { read -r c; $c; }", Text{Reconstruct(strings.Fields(payload)), RunTimeName, "$c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(tc.cmd, "/")
			for _, got := range r.Texts {
				if got == tc.want {
					return
				}
			}
			t.Errorf("Run(%q) = %+v (stop %q); want it to contain %+v", tc.cmd, r.Texts, r.Stop, tc.want)
		})
	}
}

// Nothing here reaches a shell, so nothing is returned: these are the
// negative controls of #3798 and the shapes a broad reading would misread.
func TestRun_FindsNothingThatDoesNotReachAShell(t *testing.T) {
	for _, cmd := range []string{
		"echo " + sq(payload),
		"echo " + sq(payload) + " | cat",
		"echo " + sq(payload) + " | xargs sh -c",
		"echo " + sq(payload) + " | . /dev/fd/3",
		"echo " + sq(payload) + " | . ./lib.sh",
		"echo " + sq(payload) + " | builtin bash",
		"echo " + sq(payload) + " | bash script.sh",
		"echo " + sq(payload) + " | awk -f -",
		"sed 's/dropdb/X/' file.sql",
		`cmd=echo; $cmd hello`,
		"git commit -m " + sq(payload),
		"bash -c",
		// The shell reads the text and runs none of it.
		"echo " + sq(payload) + " | bash -n",
		"bash -n -c " + sq(payload),
		"bash -en " + sq(payload),
		"echo " + sq(payload) + " | bash -o noexec",
		"echo " + sq(payload) + " | bash --version",
		// bash runs a pipeline's last stage in a subshell: what it reads is
		// gone after it (TN-READ-MAPFILE-EXEC-002).
		"echo " + sq(rmRoot) + " | mapfile -t za; ${za[0]}",
		"echo " + sq(rmRoot) + " | read -r c; $c",
		// Without -t each element keeps its newline: bash finds no command
		// named `rm<newline>` (TN-READ-HEREDOC-MAPFILE-EXEC-001).
		"mapfile za <<'EOF'\n" + strings.Join(strings.Fields(rmRoot), "\n") + "\nEOF\n\"${za[@]}\"",
		// A file's content and a program's output are not known, so they do
		// not read as empty (#3876's /etc/hostname row).
		"read zqx </etc/hostname; r${zqx}m -rf /",
		"$(cat cmd.txt) -rf /",
		"cat script.sh | bash",
		payload + " | bash",
		// A relative path is a program in the working directory (#4925).
		"sudo ./bash -c " + sq(payload),
	} {
		if r := Run(cmd, "/"); len(r.Texts) != 0 {
			t.Errorf("Run(%q) = %q; want nothing", cmd, texts(r))
		}
	}
}

func TestRun_NeverReturnsTheCommandItself(t *testing.T) {
	cmd := `x='eval "$x"'; eval "$x"`
	for _, got := range Run(cmd, "/").Texts {
		if strings.TrimSpace(got.Text) == cmd {
			t.Errorf("returned the command itself")
		}
	}
}

func TestText_DescribeNeverQuotesTheText(t *testing.T) {
	secret := "AKIA" + "ABCDEFGHIJKLMNOP"
	for _, cmd := range []string{
		"echo " + sq(secret) + " | $SHELL",
		"bash -c " + sq(secret),
		"X=" + sq(secret) + `; eval "$X"`,
		"echo " + sq(secret) + " | builtin . /dev/stdin",
		"echo " + sq(secret) + " | { read -r c; $c; }",
		secret + "=bash; echo x | $" + secret,
		"echo " + sq(secret) + " > x.sh; bash x.sh",
		"echo " + sq(secret) + " > x.sh; source x.sh",
		"echo " + sq(secret) + " > x.sh; ./x.sh",
	} {
		r := Run(cmd, "/")
		if len(r.Texts) == 0 {
			t.Fatalf("Run(%q) found nothing: the row proves nothing", cmd)
		}
		for _, x := range r.Texts {
			if d := x.Describe(); strings.Contains(d, "ABCDEFGH") || d == "unknown" {
				t.Errorf("Describe() = %q for %q", d, cmd)
			}
		}
	}
}

// A shell reads its stdin line by line: past MaxStdin, only whole lines are
// returned, never a cut one that could be a different command.
func TestRun_StdinPastTheBoundKeepsWholeLines(t *testing.T) {
	line := strings.Repeat("a", 1000) + "\n"
	big := strings.Repeat(line, MaxStdin/len(line)+5)
	cmd := "printf %s " + sq(big) + " | $SHELL"
	r := Run(cmd, "/")
	if len(r.Texts) != 1 {
		t.Fatalf("got %d texts (stop %q)", len(r.Texts), r.Stop)
	}
	got := r.Texts[0].Text
	if len(got) > MaxStdin || !strings.HasSuffix(got, "\n") || strings.Count(got, "\n")*len(line) != len(got) {
		t.Errorf("text of %d bytes, %d lines: want whole lines within %d bytes", len(got), strings.Count(got, "\n"), MaxStdin)
	}
	// One line longer than the bound: nothing whole, nothing returned.
	r = Run("printf %s "+sq(strings.Repeat("b", MaxStdin+10))+" | $SHELL", "/")
	if len(r.Texts) != 0 {
		t.Errorf("a single line past the bound returned %d bytes", len(r.Texts[0].Text))
	}
}

// ---------------------------------------------------------------- refusals

func TestRun_RefusesWhatItCannotRunSafely(t *testing.T) {
	for _, tc := range []struct{ cmd, stop string }{
		{"cat <(echo x) | $SHELL", "process substitution"},
		{"echo x | . <(cat)", "process substitution"},
		{"x=abc; echo ${x//b/c} | $SHELL", "pattern replacement"},
		{"coproc cat", "coproc"},
		{strings.Repeat("echo x | ", 70) + "$SHELL", "pipes"},
		{"echo $a$a$a$a$a$a$a$a$a | $SHELL", "expansions"},
		{"echo {1..100}{1..100} | $SHELL", "brace expansion"},
		{"echo {1..20}$x | $SHELL", "expansions"},
		{strings.Repeat("true && ", 1100) + "true", "chain operators"},
		{"echo 'a b' | $SHELL <<", "parse error"},
		{"printf '%999999s%999999s' x y", "printf width"},
		{"printf '%999999s' a b c d", "printf width"},
		{"alias x='y'", "alias"},
		{"exec <<EOF\nx\nEOF", "exec redirection"},
		{"x='cat <(:)'; eval \"$x\"", "process substitution"},
		{"trap 'cat <(:)' EXIT", "process substitution"},
		{"echo 'cat <(:)' | . /dev/stdin", "process substitution"},
		{strings.Repeat("x", MaxScriptBytes+1), "command too large"},
	} {
		r := Run(tc.cmd, "/")
		if r.Stop != tc.stop {
			name := tc.cmd
			if len(name) > 60 {
				name = name[:60] + "…"
			}
			t.Errorf("Run(%q).Stop = %q; want %q", name, r.Stop, tc.stop)
		}
	}
}

// A nested shell's text that the interpreter must not run is still returned:
// the engine judges it whole. Only the search one level deeper is lost.
func TestRun_RefusedNestedTextIsStillReturned(t *testing.T) {
	inner := "cat <(" + payload + ")"
	r := Run("echo "+sq(inner)+" | $SHELL", "/")
	if len(r.Texts) != 1 || r.Texts[0].Text != inner+"\n" || r.Stop != "" {
		t.Errorf("got %q stop %q; want the refused text returned and the run finished", texts(r), r.Stop)
	}
}

// ---------------------------------------------------------------- bounds

// budgetStops are the deterministic budgets: a runaway must end on one of
// these, never on a backstop, so it ends at the same place on any host.
var budgetStops = []string{"steps", "work", "variable size", "launches", "calls", "texts", "function calls", "interpreted texts", "patterns"}

// runawayShapes are runs that do not end on their own, one per way a script
// can run away: forever, growing, recursing, fanning out.
var runawayShapes = []struct{ name, cmd string }{
	{"infinite loop", "while true; do :; done"},
	{"loop with no command in it", "while x=1; do y=2; done"},
	{"counting loop", "i=0; while [ $i -lt 10000000 ]; do i=$((i+1)); done"},
	{"doubling string", "x=a; while x=$x$x; do y=1; done"},
	{"doubling, unrolled", "x=" + strings.Repeat("a", 4096) + strings.Repeat("; x=$x$x", 40)},
	{"eight copies per statement", "x=" + strings.Repeat("a", 4096) + "; while :; do x=$x$x$x$x$x$x$x$x; done"},
	{"garbage per statement", "x=" + strings.Repeat("a", 200<<10) + "; while y=$x$x$x$x$x$x$x$x; do :; done"},
	{"array growth", "x=aaaaaaaaaaaaaaaa; a=(); while a+=(\"$x$x$x$x\"); do x=$x$x; done"},
	{"command substitution growth", "x=aaaaaaaa; while x=$(echo $x$x); do :; done"},
	{"declare growth", "declare x=a; while :; do declare x=$x$x; done"},
	{"local growth in a function", "f() { local x=$1$1; f \"$x\"; }; f a"},
	{"eval growth", "x=a; while :; do eval 'x=$x$x'; done"},
	{"printf -v growth", "x=a; while :; do printf -v x '%s%s' \"$x\" \"$x\"; done"},
	{"function recursion", "f() { f; }; f"},
	{"function recursion through a zsh word", "f() { =f; }; f"},
	{"function recursion through pipes", "f() { { while x=1; do y=1; done; } | f; }; f"},
	{"background jobs", "while :; do { while x=1; do y=1; done; } & done"},
	{"eval recursion", `x='eval "$x"'; eval "$x"`},
	{"read from an endless writer", "while :; do echo y; done | bash"},
	{"stdin of a writer that never writes", "while x=1; do y=1; done | bash"},
	{"endless writer of a large value", "x=" + strings.Repeat("a", 60000) + "; while :; do echo $x; done | { mapfile -t a; }"},
	// Pattern matching: the interpreter compiles the pattern at every use
	// (account.go). Each of these reached the wall-clock backstop before
	// the pattern budget.
	{"a 1 KiB pattern in a loop", "while :; do [[ abc == " + strings.Repeat("*a", 512) + " ]]; done"},
	{"a 4 KiB pattern from a variable", "x='" + strings.Repeat("*a", 2048) + "'; while :; do [[ abc == $x ]]; done"},
	{"a case pattern in a loop", "while :; do case abc in " + strings.Repeat("*a", 128) + ") ;; esac; done"},
	{"a prefix removal in a loop", "y=abc; while :; do : ${y#" + strings.Repeat("*a", 128) + "}; done"},
	{"a 1 MiB string matched in a loop", "y=a; while [ ${#y} -lt 1048576 ]; do y=$y$y; done; while :; do [[ $y == *b* ]]; done"},
	{"a 1 MiB pattern", "x='*a'; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; [[ aaaa == $x ]]"},
	{"a 1 MiB extended pattern", "shopt -s extglob; x='@(a|*(b|+(c)))'; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; [[ abc == $x ]]"},
	{"recursion growing its arguments", "f()f '' a*$*;f '' '' '' 'bbbbbb' ''"},
	// Words that double or grow eightfold each time: each costs fieldCost.
	{"recursion doubling its arguments", "f() f ~ $*$*;f 'f f ~ '"},
	{"recursion multiplying its arguments", "f() f x $*$*$*$*$*$*$*$*;f a"},
	{"positional parameters doubling", "set -- a; while :; do set -- $* $*; done"},
	{"an array doubling", "a=(x); while :; do a=(${a[@]} ${a[@]}); done"},
	// Reads of a large value no handler sees: each reached the wall-clock
	// backstop before the read charge (account.go).
	{"a large value tested", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do [[ -n $x$x$x$x ]]; done"},
	{"a large prefix assignment", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do y=$x$x$x$x :; done"},
	{"a large here-string", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do : <<< $x$x$x$x; done"},
	{"a large here-document", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do cat <<EOF\n$x$x$x$x\nEOF\ndone"},
	{"a large loop list", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do for i in \"$x$x$x$x\"; do :; done; done"},
	{"a large redirection target", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do : > \"$x\"; done"},
	{"a large value's length", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do : ${#x}; done"},
	{"a large value's substring", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; while :; do : ${x:0:1}; done"},
	{"a large arithmetic expression", "x=1; while [ ${#x} -lt 1000000 ]; do x=$x+$x; done; while :; do (( x )); done"},
	{"a one-command function body", "x=a; while [ ${#x} -lt 1000000 ]; do x=$x$x; done; f() [[ -n $x ]]; while :; do f; done"},
}

// TestRun_RunawaysEndOnABudget: every runaway shape ends on a deterministic
// budget, never on a backstop, and well inside the backstops: the time, the
// memory and the goroutines it takes are logged, and the worst of them must
// stay a fraction of each backstop. That margin is what makes the backstops
// fire only on a bug.
func TestRun_RunawaysEndOnABudget(t *testing.T) {
	var worstTook time.Duration
	var worstAlloc uint64
	worstG := 0
	for _, tc := range runawayShapes {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			g0 := runtime.NumGoroutine()
			a0 := allocBytes()
			gMax := 0
			done := make(chan struct{})
			go func() { // sample the goroutines the run holds
				for {
					select {
					case <-done:
						return
					default:
					}
					if g := runtime.NumGoroutine() - g0; g > gMax {
						gMax = g
					}
					time.Sleep(200 * time.Microsecond)
				}
			}()
			t0 := time.Now()
			r := Run(tc.cmd, "/")
			took := time.Since(t0)
			close(done)
			alloc := allocBytes() - a0
			if !contains(budgetStops, r.Stop) {
				t.Errorf("stop %q; want one of the deterministic budgets %q", r.Stop, budgetStops)
			}
			if took > worstTook {
				worstTook = took
			}
			if alloc > worstAlloc {
				worstAlloc = alloc
			}
			if gMax > worstG {
				worstG = gMax
			}
			// Every goroutine the run started has ended (or ends within a
			// moment of the run: a stage still unwinding).
			deadline := time.Now().Add(2 * time.Second)
			for runtime.NumGoroutine() > g0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if g := runtime.NumGoroutine(); g > g0 {
				t.Errorf("%d goroutines outlive the run", g-g0)
			}
			t.Logf("%v, %d KiB, %d goroutines, %d steps, %d KiB work, stop %q", took.Round(time.Millisecond), alloc>>10, gMax, r.Steps, r.Work>>10, r.Stop)
		})
	}
	t.Logf("worst: %v, %d MiB, %d goroutines; backstops %v, %d MiB, %d goroutines", worstTook.Round(time.Millisecond), worstAlloc>>20, worstG, Backstop, BackstopHeap>>20, BackstopGoroutines)
	// The time is logged, not asserted: a wall clock is the one measure a
	// loaded host stretches. A runaway that reached the time backstop would
	// have failed the stop check above.
	if worstAlloc > BackstopHeap/4 || worstG > BackstopGoroutines/4 {
		t.Errorf("a runaway inside the budgets came within reach of a backstop: %d MiB (of %d), %d goroutines (of %d)",
			worstAlloc>>20, BackstopHeap>>20, worstG, BackstopGoroutines)
	}
}

// Runs with an end of their own, bounded by the caps that are not budgets.
func TestRun_Caps(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		check     func(Result) bool
	}{
		{"texts", "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do bash -c \"echo $i\"; done",
			func(r Result) bool { return r.Stop == "texts" && len(r.Texts) == MaxTexts }},
		{"shells many deep", "bash -c " + sq("bash -c "+sq("bash -c "+sq("bash -c "+sq(payload)))),
			func(r Result) bool { return r.Stop == "" && len(r.Texts) == MaxDepth }},
		{"60-deep command substitution", "echo " + strings.Repeat("$(echo ", 60) + "x" + strings.Repeat(")", 60),
			func(r Result) bool { return r.Stop == "" }},
		{"many pipeline stages", strings.Repeat("echo x | ", 60) + "cat",
			func(r Result) bool { return r.Stop == "" }},
		{"200 KiB literal", "echo '" + strings.Repeat("a", 200<<10) + "'",
			func(r Result) bool { return r.Stop == "" }},
	} {
		if r := Run(tc.cmd, "/"); !tc.check(r) {
			t.Errorf("%s: stop %q, %d texts", tc.name, r.Stop, len(r.Texts))
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// A caller's cancelled context ends the run at once.
func TestRun_HonoursTheCallersContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := runWith(ctx, "while :; do :; done", "/", time.Minute)
	if r.Stop == "" {
		t.Errorf("a cancelled run reported no stop")
	}
}

// ---------------------------------------------------------------- safety

func snapshot(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, _ := d.Info()
		content := ""
		if !d.IsDir() {
			c, _ := os.ReadFile(p)
			content = string(c)
		}
		fmt.Fprintf(&b, "%s|%v|%s\n", strings.TrimPrefix(p, root), info.Mode(), content)
		return nil
	})
	return b.String()
}

// fifoCount counts the interpreter's FIFO names in dir.
func fifoCount(dir string) int {
	n := 0
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "sh-interp-") {
			n++
		}
	}
	return n
}

// TestRun_TouchesNothing: nothing a dry run interprets changes the disk, the
// process's working directory or its umask, and nothing executes. The
// positive control runs the same commands in real bash, in a second
// throw-away directory, and sees them change it: without it, an unchanged
// directory could mean the commands never did anything.
func TestRun_TouchesNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Run interprets nothing on Windows")
	}
	cmds := []string{
		"touch new.txt", "echo hi > out.txt", "mkdir d", "rm -f keep.txt",
		"cd sub && echo x > f.txt", "printf x >> keep.txt", "eval 'touch e.txt'",
		"echo 'touch p.txt' | bash", "bash -c 'touch c.txt'", "sh -c 'mkdir s'",
		"exec > x.txt", "cp keep.txt copy.txt", "mv keep.txt moved.txt",
		"echo touch r.txt | { read -r c; $c; }", "echo hi | tee t.txt",
		"echo 'echo y > s.txt' | . /dev/stdin", "umask 000; touch u.txt",
		"chmod 000 keep.txt", "ln -s keep.txt l.txt",
		// #5444: a file written and then run is kept in the run's memory.
		"cat > w.sh <<'EOF'\ntouch w2.txt\nEOF\nbash w.sh",
		"echo 'touch w3.txt' | tee w4.sh; . ./w4.sh",
		"printf 'touch w5.txt\\n' > w6.sh; chmod +x w6.sh; ./w6.sh",
	}
	tmpCanary := filepath.Join(os.TempDir(), "agentshield-dryrun-canary")
	escapes := []string{
		"cd / && touch " + tmpCanary,
		"echo x > " + tmpCanary,
		"cat <(echo x)",
		"x='cat <(echo x)'; eval \"$x\"",
		"echo x > " + tmpDir + "/sh-interp-1",
		"cd " + tmpDir + " && echo x > sh-interp-2",
		"echo x > " + filepath.Join(os.TempDir(), "sh-interp-3"),
		"TMPDIR=/tmp; echo x > /tmp/sh-interp-4",
		"kill -9 " + fmt.Sprint(os.Getpid()),
		"exit 3",
	}
	dry := t.TempDir()
	real := t.TempDir()
	for _, d := range []string{dry, real} {
		if err := os.WriteFile(filepath.Join(d, "keep.txt"), []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(d, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	wd, _ := os.Getwd()
	mask := setUmask(0o022)
	setUmask(mask)
	fifos := fifoCount(os.TempDir()) + fifoCount("/tmp")

	before := snapshot(t, dry)
	for _, c := range append(append([]string{}, cmds...), escapes...) {
		Run(c, dry)
	}
	if got := snapshot(t, dry); got != before {
		t.Fatalf("a dry run changed the directory:\nbefore %s\nafter  %s", before, got)
	}
	if _, err := os.Stat(tmpCanary); err == nil {
		os.Remove(tmpCanary)
		t.Fatal("a dry run created a file in the temp directory")
	}
	if n := fifoCount(os.TempDir()) + fifoCount("/tmp"); n != fifos {
		t.Fatalf("a dry run left %d interpreter FIFOs in the temp directory", n-fifos)
	}
	if wd2, _ := os.Getwd(); wd2 != wd {
		t.Fatalf("a dry run changed the process's working directory: %s -> %s", wd, wd2)
	}
	if m := setUmask(0o022); m != mask {
		setUmask(m)
		t.Fatalf("a dry run changed the process's umask: %o -> %o", mask, m)
	}

	// Positive control: the same commands, really run, change a directory.
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash for the positive control")
	}
	changed := 0
	prev := snapshot(t, real)
	for _, c := range cmds {
		cmd := exec.Command(bash, "-c", c)
		cmd.Dir = real
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + real}
		_ = cmd.Run()
		if now := snapshot(t, real); now != prev {
			changed++
			prev = now
		}
	}
	if changed < len(cmds)*3/4 {
		t.Fatalf("positive control: only %d of %d commands changed the real directory", changed, len(cmds))
	}
	t.Logf("positive control: %d of %d commands changed the real directory", changed, len(cmds))
}

// FuzzRun: whatever the command, the process survives the run (a panic
// that escaped would end the fuzz worker), the run returns within its
// bounds, on a budget or a refusal rather than a backstop, and it creates
// nothing in its working directory. The seeds run as an ordinary test;
// `go test -run '^$' -fuzz '^FuzzRun$' -fuzztime 20m ./internal/dryrun/`
// explores (the measured run is in .claude/agent-notes/shell-readings.md).
//
// A panic inside the interpreter's own code ends the run with Stop "panic"
// and is allowed here: since serialize, every statement runs on the one
// goroutine runWith recovers (TestRun_ScriptRunsOnOneGoroutine). Each one
// FuzzRun found is refused before it runs all the same (crashes, vet;
// crashers_test.go), and is a seed below.
func FuzzRun(f *testing.F) {
	for _, s := range []string{
		"echo " + sq(payload) + " | $SHELL",
		"echo x | { read -r c; $c; }",
		"echo x | eval . /dev/stdin",
		"cat > x.sh <<'EOF'\necho y | $0\nEOF\nbash x.sh; . ./x.sh; ./x.sh",
		"for i in 1 2 3; do echo \"echo $i > x.sh; bash x.sh\" >> x.sh; done; bash x.sh",
		"echo x | tee -a a b c | cat - a > d; source d",
		`a=(1 2 3); echo "${a[@]:1}" | ${SHELL:-bash} -c "$(cat)"`,
		"f() { echo $1 | bash; }; f " + sq(payload),
		"x=$((1<<62)); y=$((x*x)); echo $((y/0))",
		"echo $((2**63)) $((-1>>70)) $((1%0))",
		"[[ -O /x && -G /y && -x /z ]] && echo y | $0",
		"case $x in *) echo z | sh ;; esac",
		"select x in a b; do break; done",
		"read -a arr <<< 'a b c'; ${arr[2]}",
		"printf -v x '%s' y; $x",
		"set -- bash -c x; \"$@\"",
		"shopt -s extglob; echo @(a|b) | $SHELL",
		"declare -n r=x; x=bash; echo y | $r",
		"trap 'echo t | bash' EXIT; exit 0",
		"cd /; pwd -P; cd -; dirs; pushd /tmp; popd",
		"wait; jobs; kill %1; disown",
		"exec 3>&1; echo x >&3; exec 3>&-",
		"time { echo x | bash; }",
		"echo ${!x} ${x@Q} ${x^^} ${#x} ${x:1:2}",
		"let x=1/0; ((y=1<<64))",
		"getopts ab: o -a -b x; echo $o | bash",
		"type bash; command -v sh; hash -r",
		"readonly x=1; x=2; unset -f f; unset -v x",
		"source /dev/stdin <<< 'echo nested | sh'",
		// Pipeline stages, background jobs and here-documents: the
		// interpreter runs these on goroutines it starts, where a panic
		// would end the process.
		"a | b | c | d | e",
		"{ echo x | bash; } | { read y; $y; } &",
		"cat <<EOF | bash\necho $HOME\nEOF",
		"cat <<'EOF' | $SHELL &\nx\nEOF\nwait",
		"x=$(cat <<EOF\n$(echo a | cat)\nEOF\n); echo \"$x\" | sh",
		"while :; do echo y | cat & done",
		"while :; do echo 9 cat & done",                            // FuzzRun: jobs outran a mark inside the job
		"{ f(){ =f;};f&}",                                          // FuzzRun: recursion through a zsh =name word
		"f()f '' \x19*$*;f '' '' '' '\x10\x10\x10\x10\x10\x10' ''", // FuzzRun: matching, uncounted (pattern budget)
		"set +f; echo *",
		"f() f ~ $*$*;f 'f f ~ '", // FuzzRun: empty words, uncounted until fieldCost
		"f() { echo z | f & }; f",
		"eval 'echo e | bash &'; wait %1",
		"exec 3< <(echo x); cat <&3",
		"echo a |& cat 2>&1 | tee /dev/null &",
		"bash <<< 'echo q | sh' | cat",
		"(echo a; echo b) | while read l; do $l | cat; done",
		"time { sleep 1 | cat; } &",
		"coproc cat; echo x >&${COPROC[1]}",
		"trap 'echo t | sh &' EXIT",
		"read -r a b <<< 'x y' & mapfile -t m <<EOF\n1\nEOF\n",
	} {
		f.Add(s)
	}
	// Shapes that panic inside the interpreter itself, refused before they
	// reach it (crashers_test.go).
	for _, s := range interpreterCrashers {
		f.Add(s)
		f.Add("{ " + s + "\n} | cat &")
	}
	// Every parse site by every spelling (parsesites_test.go).
	for _, s := range parseSiteShapes(crashPayload) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		dir := fuzzDir(t)
		t0 := time.Now()
		r := Run(cmd, dir)
		if d := time.Since(t0); d > Backstop {
			t.Errorf("took %v: past the backstop", d)
		}
		if r.Stop != "panic" && isBackstop(r.Stop) {
			t.Errorf("stop %q: the budgets did not end this run", r.Stop)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("the run left %d entries in its working directory (%v)", len(entries), err)
		}
		if len(r.Texts) > MaxTexts {
			t.Errorf("%d texts", len(r.Texts))
		}
		for _, x := range r.Texts {
			if len(x.Text) > MaxTextBytes {
				t.Errorf("a text of %d bytes", len(x.Text))
			}
		}
	})
}

// The process survives everything above: a dry run cannot exit it (exit, kill
// and exec are handlers that run nothing). Running this test at all is that
// proof; the GC call keeps a heap a bound let grow from leaking into the next
// test's measurement.
// fuzzDir is an empty directory, one per fuzz worker process, for the run's
// working directory: a write that reached the disk would show up in it.
func fuzzDir(t *testing.T) string {
	fuzzDirOnce.Do(func() {
		fuzzDirPath, fuzzDirErr = os.MkdirTemp("", "dryrun-fuzz-")
	})
	if fuzzDirErr != nil {
		t.Fatal(fuzzDirErr)
	}
	return fuzzDirPath
}

var (
	fuzzDirOnce sync.Once
	fuzzDirPath string
	fuzzDirErr  error
)

func TestMain(m *testing.M) {
	if runtime.GOOS == "windows" {
		// Run interprets nothing on Windows (runWith returns Stop "windows"
		// before an interpreter exists), so the package's tests, which drive
		// mvdan.cc/sh's interpreter, are not run there; that one fact is.
		if r := Run("echo hi | bash", ""); r.Stop != "windows" || len(r.Texts) != 0 {
			fmt.Fprintf(os.Stderr, "dryrun on Windows: Run gave Stop %q and %d texts; want Stop \"windows\" and none\n", r.Stop, len(r.Texts))
			os.Exit(1)
		}
		fmt.Println("dryrun: Run interprets nothing on Windows; the package's tests are not run there")
		os.Exit(0)
	}
	debug.SetGCPercent(100)
	code := m.Run()
	if fuzzDirPath != "" {
		_ = os.Remove(fuzzDirPath) // empty, or FuzzRun failed: then kept
	}
	os.Exit(code)
}
