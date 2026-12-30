package dryrun

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// #5444: a script the command writes into a file and then runs. Attack
// strings are assembled at run time (dryrun_test.go's payload).

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Run interprets nothing on Windows")
	}
}

func hasText(r Result, want Text) bool {
	for _, got := range r.Texts {
		if got == want {
			return true
		}
	}
	return false
}

func TestRun_FindsAScriptTheCommandWroteAndRan(t *testing.T) {
	skipOnWindows(t)
	p := payload + "\n"
	hd := func(target string) string { return "cat > " + target + " <<'EOF'\n" + payload + "\nEOF\n" }
	for _, tc := range []struct {
		name, cmd string
		want      Text
	}{
		{"heredoc into cat, then bash", hd("x.sh") + "bash x.sh", Text{p, ShellFile, ""}},
		{"heredoc into cat under /tmp, then bash", hd("/tmp/x.sh") + "bash /tmp/x.sh", Text{p, ShellFile, ""}},
		{"heredoc before the redirection", "cat <<'EOF' > x.sh\n" + payload + "\nEOF\nsh x.sh", Text{p, ShellFile, ""}},
		{"echo, then bash", "echo " + sq(payload) + " > x.sh; bash x.sh", Text{p, ShellFile, ""}},
		{"echo, then bash with arguments", "echo " + sq(payload) + " > x.sh && bash -e x.sh one two", Text{p, ShellFile, ""}},
		{"echo, then bash --", "echo " + sq(payload) + " > x.sh; bash -- x.sh", Text{p, ShellFile, ""}},
		{"printf, then sh", "printf '%s\\n' " + sq(payload) + " > /tmp/x.sh && sh /tmp/x.sh", Text{p, ShellFile, ""}},
		{"printf, then zsh", "printf '%s\\n' " + sq(payload) + " > /tmp/x.sh; zsh /tmp/x.sh", Text{p, ShellFile, ""}},
		{"tee, then sh", "echo " + sq(payload) + " | tee /tmp/x.sh >/dev/null; sh /tmp/x.sh", Text{p, ShellFile, ""}},
		{"tee behind sudo, then bash", "echo " + sq(payload) + " | sudo tee /etc/x.sh; sudo bash /etc/x.sh", Text{p, ShellFile, ""}},
		{"tee -a onto a file it wrote", "echo 'set -e' > x.sh; echo " + sq(payload) + " | tee -a x.sh; bash x.sh", Text{"set -e\n" + p, ShellFile, ""}},
		{"truncate then append", "echo 'set -e' > x.sh; echo " + sq(payload) + " >> x.sh; bash x.sh", Text{"set -e\n" + p, ShellFile, ""}},
		{"append to a file it did not write", "echo " + sq(payload) + " >> x.sh; bash x.sh", Text{Unknown + "\n" + p, ShellFile, ""}},
		{"a relative path from another directory", "cd /tmp && echo " + sq(payload) + " > x.sh && bash /tmp/x.sh", Text{p, ShellFile, ""}},
		{"./ spelling of the same file", "echo " + sq(payload) + " > x.sh; bash ./x.sh", Text{p, ShellFile, ""}},
		{"source", hd("x.sh") + "source x.sh", Text{p, SourceFile, ""}},
		{"dot", "printf '%s\\n' " + sq(payload) + " > /tmp/x.sh; . /tmp/x.sh", Text{p, SourceFile, ""}},
		{"run by its path", "printf '%s\\n' " + sq(payload) + " > x.sh && chmod +x x.sh && ./x.sh", Text{p, ShellFile, ""}},
		{"run by its path, #!/bin/bash", "printf '#!/bin/bash\\n%s\\n' " + sq(payload) + " > /tmp/x.sh; /tmp/x.sh", Text{"#!/bin/bash\n" + p, ShellFile, ""}},
		{"run by its path, #!/usr/bin/env bash", "printf '#!/usr/bin/env bash\\n%s\\n' " + sq(payload) + " > /tmp/x.sh; /tmp/x.sh", Text{"#!/usr/bin/env bash\n" + p, ShellFile, ""}},
		{"written and run inside a nested shell", "bash -c " + sq("echo "+sq(payload)+" > x.sh; bash x.sh"), Text{p, ShellFile, ""}},
		{"written outside, run inside a nested shell", "echo " + sq(payload) + " > /tmp/x.sh; bash -c 'bash /tmp/x.sh'", Text{p, ShellFile, ""}},
		{"cat - into the file", "echo " + sq(payload) + " | cat - > x.sh; bash x.sh", Text{p, ShellFile, ""}},
		{"cat of a written file into another", "echo " + sq(payload) + " > a.sh; cat a.sh > b.sh; bash b.sh", Text{p, ShellFile, ""}},
		{"a shell the written file runs", "echo " + sq("echo "+sq(payload)+" | bash") + " > x.sh; bash x.sh", Text{p, ShellStdin, ""}},
		{"the file as it stood when it ran", "echo " + sq(payload) + " > x.sh; bash x.sh; echo true > x.sh", Text{p, ShellFile, ""}},
		{"the file on a shell's stdin", "echo " + sq(payload) + " > /tmp/x.sh; bash < /tmp/x.sh", Text{p, ShellFile, ""}},
		{"the file on stdin of a shell told to read it", "echo " + sq(payload) + " > x.sh; sh -s < x.sh", Text{p, ShellFile, ""}},
		{"source --", "echo " + sq(payload) + " > /tmp/x.sh; source -- /tmp/x.sh", Text{p, SourceFile, ""}},
		{"a file named like a shell, run by its path", "echo " + sq(payload) + " > /tmp/bash; chmod +x /tmp/bash; /tmp/bash", Text{p, ShellFile, ""}},
		{"a file named like env, run by its path", "echo " + sq(payload) + " > /tmp/env; chmod +x /tmp/env; /tmp/env ignored", Text{p, ShellFile, ""}},
		{"run by its path behind sudo", "echo " + sq(payload) + " > x.sh; sudo ./x.sh", Text{p, ShellFile, ""}},
		// One file, two spellings: macOS's /private alias, and blanks bash
		// field-splits away from an unquoted redirection word.
		{"written under /private/tmp, run as /tmp", "echo " + sq(payload) + " > /private/tmp/x.sh; bash /tmp/x.sh", Text{p, ShellFile, ""}},
		{"written under /tmp, run as /private/tmp", hd("/tmp/x.sh") + "sh /private/tmp/x.sh", Text{p, ShellFile, ""}},
		{"redirection word after ${IFS}", "cat >${IFS}/tmp/x.sh <<'EOF'\n" + payload + "\nEOF\nsh /tmp/x.sh", Text{p, ShellFile, ""}},
		// echo and printf run as programs print what the builtins print.
		{"printf by its path", "/usr/bin/printf '%s\\n' " + sq(payload) + " > x.sh; . ./x.sh", Text{p, SourceFile, ""}},
		{"printf behind nohup", "nohup printf '%s\\n' " + sq(payload) + " > x.sh; bash x.sh", Text{p, ShellFile, ""}},
		{"echo behind sudo", "sudo echo " + sq(payload) + " > x.sh; bash x.sh", Text{p, ShellFile, ""}},
		{"echo behind timeout", "timeout 5 /bin/echo " + sq(payload) + " > x.sh; bash x.sh", Text{p, ShellFile, ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(tc.cmd, "/work")
			if !hasText(r, tc.want) {
				t.Errorf("Run(%q) = %+v (stop %q); want it to contain %+v", tc.cmd, r.Texts, r.Stop, tc.want)
			}
		})
	}
}

// Writing a file runs nothing: a file nothing runs is not read, and neither
// is a file run by a program that is not a shell, or another file.
func TestRun_AWrittenFileNothingRunsIsNotRead(t *testing.T) {
	skipOnWindows(t)
	for _, cmd := range []string{
		"cat > x.sh <<'EOF'\n" + payload + "\nEOF",
		"echo " + sq(payload) + " > x.sh",
		"echo " + sq(payload) + " | tee x.sh",
		"echo " + sq(payload) + " > x.sh; cat x.sh",
		"echo " + sq(payload) + " > x.sh; bash y.sh",
		"echo " + sq(payload) + " > a/x.sh; bash b/x.sh",
		"echo " + sq(payload) + " > x.sh; bash -n x.sh",
		"echo " + sq(payload) + " > x.sh; python3 x.sh",
		"echo " + sq(payload) + " > x.sh; ./y.sh",
		// A #! line that names a program other than a shell.
		"printf '#!/usr/bin/env python3\\n%s\\n' " + sq(payload) + " > x.py; ./x.py",
		// A name with no slash is looked up on PATH, not in the directory.
		"echo " + sq(payload) + " > x.sh; x.sh",
		// An option of cat's or tee's this run does not model.
		"cat -n > x.sh <<'EOF'\n" + payload + "\nEOF\nbash x.sh",
		"echo " + sq(payload) + " | tee --output-error=warn x.sh; bash x.sh",
		"echo " + sq(payload) + " | ./cat > x.sh; bash x.sh",
		// Not read (files.go): the written file reaching a shell other than
		// as its script file, and a relative path a nested shell resolves
		// from the directory the run started in.
		"echo " + sq(payload) + " > x.sh; f=x.sh; bash < $f",
		"echo " + sq(payload) + " > x.sh; bash -n < x.sh",
		"cat > x.sh <<'EOF'\n" + payload + "\nEOF\n" + `eval "$(cat x.sh)"`,
		"cd /tmp; echo " + sq(payload) + " > x.sh; bash -c 'bash x.sh'",
		// cat's output anywhere but a kept file or a shell's pipe is Unknown,
		// as before.
		"x=$(echo " + sq(payload) + " | cat); echo \"$x\" | bash",
		// A pipe no shell runs as its script.
		"cat <<'EOF' | wc -l\n" + payload + "\nEOF",
		"cat <<'EOF' | bash -n\n" + payload + "\nEOF",
		"cat <<'EOF' | bash x.sh\n" + payload + "\nEOF",
		"cat <<'EOF' | bash < /dev/null\n" + payload + "\nEOF",
		"cat -n <<'EOF' | bash\n" + payload + "\nEOF",
	} {
		r := Run(cmd, "/work")
		for _, got := range r.Texts {
			if strings.Contains(got.Text, payload) {
				t.Errorf("Run(%q) = %q; want no text holding the payload", cmd, texts(r))
				break
			}
		}
	}
}

// What cat and tee copy into a pipe is what the shell at the other end runs.
// It is read last (Result.Traps), and the run itself still reads an Unknown
// line there.
func TestRun_FindsAScriptPipedThroughCat(t *testing.T) {
	skipOnWindows(t)
	hd := " <<'EOF' | bash\n" + payload + "\nEOF"
	for _, cmd := range []string{
		"cat" + hd,
		"cat -" + hd,
		"sudo cat" + hd,
		"tee /tmp/t" + hd,
		"cat <<'EOF' | sudo sh -s\n" + payload + "\nEOF",
		"cat <<'EOF' | $SHELL\n" + payload + "\nEOF",
		"cat <<< " + sq(payload) + " | bash",
		"echo " + sq(payload) + " | cat | bash",
		"echo " + sq(payload) + " | tee /tmp/t | bash",
		"echo " + sq(payload) + " > /tmp/x.sh; cat /tmp/x.sh | bash",
		"for i in 1; do cat" + hd + "\ndone",
		"/usr/bin/echo " + sq(payload) + " | bash",
		"sudo echo " + sq(payload) + " | sh",
		"/usr/bin/printf '%s\\n' " + sq(payload) + " | bash",
		"{ echo true; cat x.sh; } | bash; echo " + sq(payload) + " > x.sh; { echo true; cat x.sh; } | bash",
	} {
		r := Run(cmd, "/work")
		found := false
		for _, got := range r.Traps {
			found = found || got.Text == payload+"\n" && got.Reach == ShellStdin
		}
		if !found {
			t.Errorf("Run(%q): last texts %+v (stop %q); want the payload on a shell's stdin", cmd, r.Traps, r.Stop)
		}
		for _, got := range r.Texts {
			if strings.Contains(got.Text, payload) {
				t.Errorf("Run(%q): the run itself read the payload: %+v", cmd, got)
			}
		}
	}
}

// Decoy pipes take no slot and no budget of a script the command writes and
// runs, or of a trap.
func TestRun_PipedCopiesHideNoOtherText(t *testing.T) {
	skipOnWindows(t)
	const decoys = "for i in {1..80}; do echo \": $i\" | cat | bash; done; "
	if r := Run(decoys+"echo "+sq(payload)+" > x.sh; bash x.sh", "/work"); !hasText(r, Text{payload + "\n", ShellFile, ""}) {
		t.Errorf("80 decoy pipes hid the written script (stop %q)", r.Stop)
	}
	r := Run(decoys+"trap "+sq(payload)+" EXIT", "/work")
	if len(r.Traps) == 0 || r.Traps[0].Text != payload {
		t.Errorf("80 decoy pipes: the trap's body is not read first: %+v (stop %q)", r.Traps, r.Stop)
	}
}

// What one run wrote is gone when it ends: Shield is stateless across calls
// (ADR-002), so a file written by one command line and run by the next is
// not read.
func TestRun_WrittenFilesAreTheRunsOwn(t *testing.T) {
	skipOnWindows(t)
	if r := Run("echo "+sq(payload)+" > /tmp/x.sh", "/work"); len(r.Texts) != 0 {
		t.Fatalf("writing alone found %q", texts(r))
	}
	if r := Run("bash /tmp/x.sh", "/work"); len(r.Texts) != 0 {
		t.Errorf("a later run read the earlier run's file: %q", texts(r))
	}
	// Positive control: the same two in one command are read.
	if r := Run("echo "+sq(payload)+" > /tmp/x.sh; bash /tmp/x.sh", "/work"); len(r.Texts) == 0 {
		t.Errorf("one command writing and running the file found nothing: the row proves nothing")
	}
}

// The bounds: at most maxFiles paths are kept, and a file past
// MaxTextBytes reads as Unknown.
func TestRun_WrittenFileBounds(t *testing.T) {
	skipOnWindows(t)
	loop := fmt.Sprintf("for i in {1..%d}; do echo %s > f$i.sh; done; ", maxFiles+6, sq(payload))
	if r := Run(loop+"bash f1.sh", "/work"); !hasText(r, Text{payload + "\n", ShellFile, ""}) {
		t.Errorf("the first file of %d was not kept: %+v (stop %q)", maxFiles+6, r.Texts, r.Stop)
	}
	if r := Run(loop+fmt.Sprintf("bash f%d.sh", maxFiles+6), "/work"); len(r.Texts) != 0 {
		t.Errorf("a file past maxFiles was kept: %q", texts(r))
	}
	big := fmt.Sprintf("printf '%%0%dd\\n' 0 > x.sh; echo %s >> x.sh; bash x.sh", MaxTextBytes, sq(payload))
	if r := Run(big, "/work"); len(r.Texts) != 0 {
		t.Errorf("a file past MaxTextBytes was read: %d texts (stop %q)", len(r.Texts), r.Stop)
	}
	// Control: the same file under the bound is read.
	small := fmt.Sprintf("printf '%%0%dd\\n' 0 > x.sh; echo %s >> x.sh; bash x.sh", 100, sq(payload))
	if r := Run(small, "/work"); len(r.Texts) == 0 {
		t.Errorf("the control under the bound found nothing (stop %q)", r.Stop)
	}
}

func TestRunsAsShellScript(t *testing.T) {
	for text, want := range map[string]bool{
		"echo hi\n":                      true,
		"#!/bin/sh\necho hi\n":           true,
		"#!/bin/bash -e\necho hi\n":      true,
		"#! /usr/bin/env bash\n":         true,
		"#!/usr/bin/env -S bash -e\n":    true,
		"#!/usr/bin/env FOO=1 zsh\n":     true,
		"#!/usr/local/bin/dash\n":        true,
		"#!/usr/bin/env python3\nx=1\n":  false,
		"#!/usr/bin/perl\n":              false,
		"#!/usr/bin/env\n":               false,
		"#!\n":                           false,
		"#!/usr/bin/fish\necho hi\n":     false,
		"#!/usr/bin/env node\nconsole\n": false,
	} {
		if got := runsAsShellScript(text); got != want {
			t.Errorf("runsAsShellScript(%q) = %v, want %v", text, got, want)
		}
	}
}

// A side reading adds texts and never steers the run: a shell that runs a
// written file prints Unknown and source reads Unknown there, as before
// #5444, so what the run believes a file holds (which can be stale) never
// decides which way the run goes.
func TestRun_SideReadingsNeverSteerTheRun(t *testing.T) {
	skipOnWindows(t)
	p := payload + "\n"
	for _, tc := range []struct {
		name, cmd string
		want      []Text
	}{
		{"a written file's output is not known",
			"echo 'echo ok' > x.sh; [ \"$(bash x.sh)\" = ok ] || echo " + sq(payload) + " | $SHELL",
			[]Text{{p, ShellStdin, "$SHELL"}, {"echo ok\n", ShellFile, ""}}},
		{"a sourced file does not end the run",
			"echo 'exit 0' > x.sh; source x.sh; echo " + sq(payload) + " | $SHELL",
			[]Text{{p, ShellStdin, "$SHELL"}, {"exit 0\n", SourceFile, ""}}},
		{"a sourced file does not change the run's names",
			"echo 'SHELL=/bin/true' > x.sh; . ./x.sh; echo " + sq(payload) + " | $SHELL",
			[]Text{{p, ShellStdin, "$SHELL"}, {"SHELL=/bin/true\n", SourceFile, ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(tc.cmd, "/work")
			for _, w := range tc.want {
				if !hasText(r, w) {
					t.Errorf("Run(%q) = %+v (stop %q); want it to contain %+v", tc.cmd, r.Texts, r.Stop, w)
				}
			}
		})
	}
}

// The run's own texts come first, then the side readings': the engine
// judges every text found without a side reading before any side reading.
func TestRun_SideReadingsComeLast(t *testing.T) {
	skipOnWindows(t)
	r := Run("echo aaa > x.sh; bash x.sh; echo zzz | $SHELL", "/work")
	want := []Text{{"zzz\n", ShellStdin, "$SHELL"}, {"aaa\n", ShellFile, ""}}
	if len(r.Texts) != len(want) || r.Texts[0] != want[0] || r.Texts[1] != want[1] {
		t.Errorf("Texts = %+v, want %+v", r.Texts, want)
	}
	// A run that stopped on a bound reads no side reading.
	many := "echo aaa > x.sh; bash x.sh; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do bash -c \"echo $i\"; done"
	r = Run(many, "/work")
	if r.Stop != "texts" || hasText(r, Text{"aaa\n", ShellFile, ""}) {
		t.Errorf("stop %q, texts %q; want the run stopped on texts and no side reading", r.Stop, texts(r))
	}
}

// The body of a trap is found whatever its signal (#5547), after every written
// file and apart from Texts, so it never takes the place of another text.
func TestRun_FindsTheBodyOfATrap(t *testing.T) {
	skipOnWindows(t)
	has := func(r Result, w Text) bool { return hasText(Result{Texts: r.Traps}, w) }
	want := Text{"echo body", TrapBody, ""}
	for _, cmd := range []string{
		"trap 'echo body' EXIT", "trap 'echo body' 0", "trap 'echo body' ERR",
		"trap 'echo body' TERM", `trap "echo body" INT TERM`, "trap $'echo body' HUP",
		"trap -- 'echo body' EXIT", "builtin trap 'echo body' TERM", "command trap 'echo body' TERM",
		`x='echo body'; trap "$x" TERM`, "f() { trap 'echo body' TERM; }; f",
	} {
		if r := Run(cmd, "/work"); !has(r, want) || len(r.Texts) != 0 {
			t.Errorf("Run(%q) = traps %+v, texts %+v (stop %q); want the trap %+v", cmd, r.Traps, r.Texts, r.Stop, want)
		}
	}
	for _, cmd := range []string{"trap - EXIT", "trap '' INT", "trap -p EXIT", "trap", `echo "trap 'echo body' EXIT"`} {
		if r := Run(cmd, "/work"); len(r.Texts)+len(r.Traps) != 0 {
			t.Errorf("Run(%q) = %+v, traps %+v; want no text", cmd, r.Texts, r.Traps)
		}
	}
	r := Run("trap 'echo body' TERM; echo aaa > x.sh; bash x.sh; echo zzz | $SHELL", "/work")
	if len(r.Texts) != 2 || r.Side != 1 || r.Texts[1] != (Text{"aaa\n", ShellFile, ""}) || len(r.Traps) != 1 || r.Traps[0] != want {
		t.Errorf("Texts = %+v, side %d, traps %+v; want the trap's body apart", r.Texts, r.Side, r.Traps)
	}
	// Every trap of a command, not only the first.
	r = Run("trap 'echo one' TERM; trap 'echo two' EXIT", "/work")
	if !has(r, Text{"echo one", TrapBody, ""}) || !has(r, Text{"echo two", TrapBody, ""}) {
		t.Errorf("traps = %+v; want both bodies", r.Traps)
	}
	// A run that stops after the trap, or on its body, still returns the body,
	// as it returns a `bash -c` body found before the stop.
	for _, tc := range []struct{ cmd, body, stop string }{
		{"trap 'echo body' TERM; while :; do :; done", "echo body", "calls"},
		{"trap 'echo body' TERM; trap ': <(:)' EXIT", "echo body", "process substitution"},
		{"trap 'echo body; : <(:)' TERM", "echo body; : <(:)", "process substitution"},
	} {
		if r := Run(tc.cmd, "/work"); r.Stop != tc.stop || !has(r, Text{tc.body, TrapBody, ""}) {
			t.Errorf("Run(%q) = %+v (stop %q); want %q and stop %q", tc.cmd, r.Traps, r.Stop, tc.body, tc.stop)
		}
	}
}

// cat and tee copy their input into a file the run keeps; any other
// spelling prints Unknown as before.
func TestCopier(t *testing.T) {
	skipOnWindows(t)
	for _, tc := range []struct{ cmd, want string }{
		{"echo hi | cat > f; bash f", "hi\n"},
		{"echo hi | /bin/cat - > f; bash f", "hi\n"},
		{"cat > f <<'EOF'\nhi\nEOF\nbash f", "hi\n"},
		{"echo hi | tee f; bash f", "hi\n"},
		{"echo hi | sudo /usr/bin/tee -a f > /dev/null; bash f", Unknown + "\nhi\n"},
		{"echo hi > f; echo ho | tee -ai f; bash f", "hi\nho\n"},
		{"echo hi | tee -- a b; bash b", "hi\n"},
		{"echo hi | tee a > b; bash b", "hi\n"},
	} {
		if r := Run(tc.cmd, "/work"); !hasText(r, Text{tc.want, ShellFile, ""}) {
			t.Errorf("Run(%q) = %+v; want %q read from the file", tc.cmd, r.Texts, tc.want)
		}
	}
	for _, cmd := range []string{
		"echo hi | cat -n > f; bash f",
		"echo hi | ./cat > f; bash f",
		"echo hi | tee --output-error f; bash f",
		"echo hi | tee; bash f",
		// echo and printf as programs print Unknown anywhere but a kept file.
		"x=$(/usr/bin/printf hi); echo \"$x\" | bash",
		"nohup echo hi | bash",
		"/usr/bin/printf -v x hi > f; bash f",
	} {
		r := Run(cmd, "/work")
		for _, got := range r.Texts {
			if strings.Contains(got.Text, "hi") {
				t.Errorf("Run(%q) = %q; want the program not modelled", cmd, texts(r))
			}
		}
	}
}

// A printf run as a program with -v is not modelled: `-v` is bash's
// builtin's, and a HandlerContext.Builtin that knew it would assign the
// variable in the runner, where `x` would steer the run away from the shell
// main reads. mvdan.cc/sh v3.14's builtin has no -v (it prints "-v" as the
// format), so the guard is checked through the file: it holds one Unknown
// line, as before #5444, and nothing is read from it.
func TestCopier_PrintfProgramAssignsNoVariable(t *testing.T) {
	skipOnWindows(t)
	want := Text{payload + "\n", ShellStdin, "$SHELL"}
	for _, prog := range []string{"/usr/bin/printf", "nohup printf", "sudo printf"} {
		cmd := prog + " -v x ok > /tmp/f; [ \"$x\" = ok ] || echo " + sq(payload) + " | $SHELL"
		if r := Run(cmd, "/work"); !hasText(r, want) {
			t.Errorf("Run(%q) = %+v (stop %q); want it to contain %+v", cmd, r.Texts, r.Stop, want)
		}
		cmd = prog + " -v x ok > /tmp/f; bash /tmp/f"
		if r := Run(cmd, "/work"); len(r.Texts) != 0 {
			t.Errorf("Run(%q) = %q; want the program not modelled and nothing read", cmd, texts(r))
		}
	}
}

// #5459 review, C1: cat and tee read a stdin only when no later command
// can. In bash a failed output redirection (`> /`, `> .`, a missing
// directory) means the program never runs, and a later reader of the shared
// stdin gets the text; what a redirection would do is not modelled. So with
// a shared stdin they read nothing and print one Unknown line, exactly as a
// program the run does not model: each row decides as its twin with the
// program renamed.
func TestRun_ACopierNeverReadsASharedStdin(t *testing.T) {
	skipOnWindows(t)
	hd := " <<'EOF'\n" + payload + "\nEOF"
	for _, cmd := range []string{
		"{ cat > /; $SHELL; }" + hd,
		"{ cat > /; bash; }" + hd,
		"{ cat > .; $SHELL; }" + hd,
		"{ cat > ~; bash; }" + hd,
		"{ cat > /tmp/bb; $SHELL; }" + hd,
		"{ cat - > /tmp/bb; $SHELL; }" + hd,
		"{ tee /tmp/aa > /; $SHELL; }" + hd,
		"{ tee /tmp/bb > /dev/null; $SHELL; }" + hd,
		"( cat > /tmp/bb; $SHELL )" + hd,
		"( cat > /; { $SHELL; } )" + hd,
		"f() { cat > /; $SHELL; }; f" + hd,
		"printf '%s\\n' " + sq(payload) + " | { cat > /nonexistent-dir/aa; $SHELL; }",
		// The first stage of a pipeline reads the stdin around it.
		"{ cat > /tmp/bb | true; $SHELL; }" + hd,
		// A duplicated stdin is the shared one.
		"{ cat <&0 > /tmp/bb; $SHELL; }" + hd,
		"while true; do cat > /tmp/bb; $SHELL; break; done" + hd,
	} {
		twin := strings.NewReplacer("cat ", "xcat ", "tee ", "xtee ").Replace(cmd)
		r, rt := Run(cmd, "/work"), Run(twin, "/work")
		if !reflect.DeepEqual(r.Texts, rt.Texts) || r.Stop != rt.Stop {
			t.Errorf("Run(%q) = %+v (stop %q); its twin with an unmodelled program found %+v (stop %q)", cmd, r.Texts, r.Stop, rt.Texts, rt.Stop)
		}
		found := false
		for _, got := range r.Texts {
			found = found || got.Text == payload+"\n" && got.Reach == ShellStdin
		}
		if !found {
			t.Errorf("Run(%q) = %+v; want the shell to read the here-document", cmd, r.Texts)
		}
	}
	// A stdin of the statement's own is read: its own here-document or
	// here-string, a pipe it is a later stage of, a subshell it is alone in.
	for _, cmd := range []string{
		"cat > x.sh" + hd + "\nbash x.sh",
		"cat 0<<'EOF' > x.sh\n" + payload + "\nEOF\nbash x.sh",
		"cat > x.sh <<< " + sq(payload) + "; bash x.sh",
		"echo " + sq(payload) + " | cat > x.sh; bash x.sh",
		"echo a | echo " + sq(payload) + " | cat > x.sh; bash x.sh",
		"( cat > x.sh )" + hd + "\nbash x.sh",
		"tee x.sh > /dev/null" + hd + "\nbash x.sh",
	} {
		if r := Run(cmd, "/work"); !hasText(r, Text{payload + "\n", ShellFile, ""}) {
			t.Errorf("Run(%q) = %+v (stop %q); want the written file read", cmd, r.Texts, r.Stop)
		}
	}
}

// #5459 review, C2 and C3: what the copier materializes (a printf program's
// width, what cat and tee read) is its own count, never the run's work. The
// run before #5444 discarded every write, and a write to /dev/null still is,
// so each padded row must spend exactly what its /dev/null twin spends,
// stop where it stops and find the payload it finds. Any new charge on the
// run's budgets fails Work here before it can halt the run early.
func TestRun_KeepingAFileSpendsNothingOfTheRun(t *testing.T) {
	skipOnWindows(t)
	pad := strings.Repeat("a", 4000)
	tail := "\n$SHELL <<'EOF'\n" + payload + "\nEOF"
	for name, loop := range map[string]string{
		"printf by its path, wide":   "for i in 1 2 3 4 5 6 7 8 9; do /usr/bin/printf '%1000000s' a > @F@; done",
		"printf behind nohup, wide":  "for i in 1 2 3 4 5 6 7 8 9; do nohup printf '%1000000s' a > @F@; done",
		"cat from a here-document":   "i=0; while [ $i -lt 1500 ]; do cat > @F@ <<'XX'\n" + pad + "\nXX\ni=$((i+1)); done",
		"tee from a here-document":   "i=0; while [ $i -lt 1500 ]; do tee @F@ > /dev/null <<'XX'\n" + pad + "\nXX\ni=$((i+1)); done",
		"cat from a pipe":            "i=0; while [ $i -lt 100 ]; do echo " + strings.Repeat(pad, 5) + " | cat > @F@; i=$((i+1)); done", // under MaxLaunches
		"cat from a here-string":     "i=0; while [ $i -lt 1500 ]; do cat > @F@ <<< " + pad + "; i=$((i+1)); done",
		"cat into a pipe":            "i=0; while [ $i -lt 100 ]; do cat <<'XX' | tee @F@ | true\n" + strings.Repeat(pad, 5) + "\nXX\ni=$((i+1)); done",
		"echo by its path, piped":    "i=0; while [ $i -lt 100 ]; do /bin/echo " + strings.Repeat(pad, 5) + " | tee @F@ | true; i=$((i+1)); done",
		"echo by its path, appended": "i=0; while [ $i -lt 1500 ]; do /bin/echo " + pad + " >> @F@; i=$((i+1)); done",
		// #5459 pass 2, N1: cat copying a file the run wrote, many operands
		// a call. Uncharged, 150 calls copied about 5.8 GB and ran into the
		// wall-clock bound before the payload.
		"cat of written files": "printf '%65000s' a > a; i=0; while [ $i -lt 150 ]; do cat" + strings.Repeat(" a", 600) + " > @F@; i=$((i+1)); done",
		// S1: tee writing its input once per destination.
		"tee to many destinations": "i=0; while [ $i -lt 60 ]; do tee" + strings.Repeat(" @F@", 1000) + " > /dev/null <<'XX'\n" + pad + "\nXX\ni=$((i+1)); done",
	} {
		// The same length, so the two commands differ only in the file.
		kept := strings.ReplaceAll(loop, "@F@", "/tmp/aaaa") + tail
		discarded := strings.ReplaceAll(loop, "@F@", "/dev/null") + tail
		rk, rd := Run(kept, "/work"), Run(discarded, "/work")
		if rk.Stop != rd.Stop || rk.Work != rd.Work || rk.Steps != rd.Steps || !reflect.DeepEqual(rk.Texts, rd.Texts) {
			t.Errorf("%s: kept: stop %q, work %d, steps %d, texts %q; discarded: stop %q, work %d, steps %d, texts %q",
				name, rk.Stop, rk.Work, rk.Steps, texts(rk), rd.Stop, rd.Work, rd.Steps, texts(rd))
		}
		if rk.Stop != "" || !hasText(rk, Text{payload + "\n", ShellStdin, "$SHELL"}) {
			t.Errorf("%s: stop %q, texts %q; want the run to end on its own with the payload found", name, rk.Stop, texts(rk))
		}
	}
}

// The copier's own count: past maxCopyBytes it models nothing more (a
// printf program prints one Unknown line, as before #5444) and the run goes
// on. A builtin's redirection is not the copier's: it is still kept.
func TestRun_CopierCountEndsTheCopierNotTheRun(t *testing.T) {
	skipOnWindows(t)
	// The count is exact. Wide printf programs and one filler spend it to
	// `left` bytes; the payload's printf program then costs `last`.
	wide := printfSize([]string{"%1000000s", "a"})
	n := maxCopyBytes / wide
	last := printfSize([]string{`%s\n`, payload})
	upTo := func(left int) string {
		rest := maxCopyBytes - n*wide - left
		w := rest
		for w > 0 && printfSize([]string{fmt.Sprintf("%%%ds", w), "a"}) > rest {
			w--
		}
		if printfSize([]string{fmt.Sprintf("%%%ds", w), "a"}) != rest {
			t.Fatalf("no filler width spends exactly %d bytes", rest)
		}
		return fmt.Sprintf("for i in {1..%d}; do /usr/bin/printf '%%1000000s' a > /tmp/aaaa; done; /usr/bin/printf '%%%ds' a > /tmp/aaaa; ", n, w)
	}
	byProgram := "/usr/bin/printf '%s\\n' " + sq(payload) + " > x.sh; bash x.sh"
	want := Text{payload + "\n", ShellFile, ""}
	if r := Run(upTo(last)+byProgram, "/work"); r.Stop != "" || !hasText(r, want) {
		t.Errorf("the last byte of the count: stop %q, texts %q; want the written file read", r.Stop, texts(r))
	}
	over := upTo(last - 1)
	if r := Run(over+byProgram, "/work"); r.Stop != "" || hasText(r, want) {
		t.Errorf("one byte past the count: stop %q, texts %q; want the run to end on its own and the printf program not modelled", r.Stop, texts(r))
	}
	// Spent (the payload's printf program crosses it), the copier models
	// nothing more, not even what costs no count.
	spent := over + "/usr/bin/printf '%s\\n' " + sq(payload) + " > y.sh; "
	if r := Run(spent+"/bin/echo "+sq(payload)+" > x.sh; bash x.sh", "/work"); r.Stop != "" || hasText(r, want) {
		t.Errorf("past the count, an echo program: stop %q, texts %q; want it not modelled", r.Stop, texts(r))
	}
	// A builtin's redirection is not the copier's: still kept.
	if r := Run(spent+"echo "+sq(payload)+" > x.sh; bash x.sh", "/work"); r.Stop != "" || !hasText(r, want) {
		t.Errorf("past the count, a builtin's redirection: stop %q, texts %q; want the written file read", r.Stop, texts(r))
	}
}

// A side reading is interpreted a level deeper than the shell that ran the
// file, within MaxDepth: a file written by a side reading two levels down
// is returned, and what it hands a shell is not read.
func TestRun_SideReadingsKeepTheDepthBound(t *testing.T) {
	skipOnWindows(t)
	deepest := "echo deepest-text"
	l3 := "bash -c " + sq(deepest)
	l2 := "echo " + sq(l3) + " > c.sh; bash c.sh"
	l1 := "echo " + sq(l2) + " > b.sh; bash b.sh"
	has := func(r Result, text string) bool {
		for _, got := range r.Texts {
			if strings.TrimSpace(got.Text) == text {
				return true
			}
		}
		return false
	}
	r := Run("echo "+sq(l1)+" > a.sh; bash a.sh", "/work")
	for _, text := range []string{l1, l2, l3} {
		if !has(r, text) {
			t.Errorf("texts %q (stop %q); want %q among them", texts(r), r.Stop, text)
		}
	}
	if has(r, deepest) {
		t.Errorf("texts %q: a side reading was interpreted past MaxDepth (%d)", texts(r), MaxDepth)
	}
	// Control: one level less, the -c text is read.
	if r := Run("echo "+sq(l2)+" > b.sh; bash b.sh", "/work"); !has(r, deepest) {
		t.Errorf("texts %q (stop %q); want %q among them", texts(r), r.Stop, deepest)
	}
}
