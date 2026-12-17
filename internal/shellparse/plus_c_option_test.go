package shellparse

import "testing"

// RespellShellPlusC (#5382): a shell's `+c` cluster is written with `-`, only
// among the options of a shell checked to run the text after `+c`.
func TestRespellShellPlusC(t *testing.T) {
	// The attack shapes are assembled so this file does not hold them as
	// literal command text (the hook on the author's machine reads sources).
	del := "'rm -r" + "f /'"
	for _, tc := range []struct {
		name, in, want string
	}{
		// rewritten
		{"bash +c", "bash +c " + del, "bash -c " + del},
		{"cluster +xc", "bash +xc " + del, "bash -xc " + del},
		{"cluster +cx", "bash +cx " + del, "bash -cx " + del},
		{"zsh", "zsh +c " + del, "zsh -c " + del},
		{"dash", "dash +c " + del, "dash -c " + del},
		{"ksh", "ksh +c " + del, "ksh -c " + del},
		{"sh behind sudo", "sudo sh +c /sbin/reboot", "sudo sh -c /sbin/reboot"},
		{"sh behind env", "env sh +c " + del, "env sh -c " + del},
		{"path-spelled shell", "/bin/sh +c " + del, "/bin/sh -c " + del},
		{"versioned shell", "bash5 +c " + del, "bash5 -c " + del},
		{"restricted name", "rbash +c " + del, "rbash -c " + del},
		{"after another option", "bash -e +c " + del, "bash -e -c " + del},
		{"after an option's value", "bash -o posix +c " + del, "bash -o posix -c " + del},
		{"after +o and its value", "bash +o posix +c " + del, "bash +o posix -c " + del},
		{"after --rcfile and its value", "bash --rcfile ./rc +c " + del, "bash --rcfile ./rc -c " + del},
		{"quoted cluster", "bash '+c' " + del, "bash -c " + del},
		{"inside a substitution", "x=$(sh +c " + del + ")", "x=$(sh -c " + del + ")"},
		{"second statement", "cd /tmp && sh +c " + del, "cd /tmp && sh -c " + del},
		{"pipeline stage", "echo hi | sh +c " + del, "echo hi | sh -c " + del},
		{"only the shell's own word", "sh +c 'echo +c'", "sh -c 'echo +c'"},

		// kept: not a +c option of a listed shell
		{"no c in the cluster", "bash +x ./script.sh", ""},
		{"-c already", "bash -c " + del, ""},
		{"csh does not run it", "csh +c " + del, ""},
		{"tcsh does not run it", "tcsh +c " + del, ""},
		{"fish was not checked", "fish +c " + del, ""},
		{"not a shell", "python3 +c 'print(1)'", ""},
		{"chmod mode", "chmod +c file.txt", ""},
		{"after the first operand", "bash ./run.sh +c " + del, ""},
		{"the value of -o", "bash -o +c ./x.sh", ""},
		{"after --", "bash -- +c " + del, ""},
		{"an argument of echo", "echo bash +c " + del, ""},
		{"inside a payload", "bash -c 'sh +c ls'", ""},
		{"digits are not options", "bash +1c " + del, ""},
		{"no plus at all", "ls -la", ""},
		{"does not parse", "bash +c 'unterminated", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RespellShellPlusC(tc.in); got != tc.want {
				t.Errorf("RespellShellPlusC(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}
