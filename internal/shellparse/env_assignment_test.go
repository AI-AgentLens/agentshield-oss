package shellparse

import (
	"strings"
	"testing"
)

// TestEnvAssignmentPrefix: each spelling env(1) reads as "set NAME, run
// program" gives its twin without env; everything else gives "" (#5584).
func TestEnvAssignmentPrefix(t *testing.T) {
	for _, tc := range []struct{ name, cmd, want string }{
		{"plain", "env A=1 prog x", "A=1 prog x"},
		{"several", "env A=1 B=2 prog x", "A=1 B=2 prog x"},
		{"absolute path", "/usr/bin/env A=1 prog", "A=1 prog"},
		{"quoted command word", `"env" A=1 prog`, "A=1 prog"},
		{"escaped command word", `\env A=1 prog`, "A=1 prog"},
		{"capitalised command word", "ENV A=1 prog", "A=1 prog"},
		{"after a prefix assignment", "Z=0 env A=1 prog", "Z=0 A=1 prog"},
		{"second statement", "true; env A=1 prog; ls", "true; A=1 prog; ls"},
		{"in a substitution", "echo $(env A=1 prog)", "echo $(A=1 prog)"},
		{"line continuation", "env \\\n A=1 prog", "A=1 prog"},

		// Options before the assignments, GNU and BSD.
		{"-i", "env -i A=1 prog", "A=1 prog"},
		{"lone dash", "env - A=1 prog", "A=1 prog"},
		{"-u NAME", "env -u B A=1 prog", "A=1 prog"},
		{"-uNAME", "env -uB A=1 prog", "A=1 prog"},
		{"cluster ending in a value option", "env -iu B A=1 prog", "A=1 prog"},
		{"-C dir", "env -C /srv A=1 prog", "A=1 prog"},
		{"-P altpath (BSD)", "env -P /bin A=1 prog", "A=1 prog"},
		{"-a argv0 (GNU)", "env -a foo A=1 prog", "A=1 prog"},
		{"end of options", "env -i -- A=1 prog", "A=1 prog"},
		{"--unset=NAME", "env --unset=B A=1 prog", "A=1 prog"},
		{"--unset NAME", "env --unset B A=1 prog", "A=1 prog"},
		{"--chdir DIR", "env --chdir /srv A=1 prog", "A=1 prog"},
		{"--ignore-environment", "env --ignore-environment A=1 prog", "A=1 prog"},
		{"unique long prefix", "env --ignore-e A=1 prog", "A=1 prog"},
		{"optional value stays attached", "env --block-signal A=1 prog", "A=1 prog"},
		{"quoted option", `env "-i" A=1 prog`, "A=1 prog"},

		// Quoted assignments.
		{"quoted value", `env A="x y" prog`, `A="x y" prog`},
		{"whole word quoted", `env "A=1" prog`, "A=1 prog"},
		{"whole word single quoted", `env 'A=/tmp/x' prog`, "A=/tmp/x prog"},
		{"whole word quoted, reference", `env "A=/x:$B" prog`, "A=/x:$B prog"},
		{"whole word quoted, space", `env "A=x y" prog`, `A="x y" prog`},
		{"single-quoted dollar stays literal", `env 'A=$B' prog`, `A='$B' prog`},
		{"tilde stays quoted", `env "A=~/x" prog`, `A="~/x" prog`},
		{"quote inside the name", `env A"BC"=1 prog`, "ABC=1 prog"},
		{"escape inside the name", `env A\BC=1 prog`, "ABC=1 prog"},

		// Wrappers around env, env around wrappers.
		{"behind sudo", "sudo env A=1 prog", "A=1 prog"},
		{"behind sudo -u", "sudo -u root env A=1 prog", "A=1 prog"},
		{"behind nice", "nice -n 5 env A=1 prog", "A=1 prog"},
		{"env env", "env env A=1 prog", "A=1 prog"},
		{"two envs", "env A=1 env B=2 prog", "A=1 B=2 prog"},
		{"wrapper after env is kept", "env A=1 sudo prog", "A=1 sudo prog"},
		{"wrapper between two envs", "env A=1 nice env B=2 prog", "A=1 B=2 prog"},

		// sudo hands its program the assignments in front of it (#5585).
		{"sudo", "sudo A=1 prog x", "A=1 prog x"},
		{"sudo, absolute path", "/usr/bin/sudo A=1 prog", "A=1 prog"},
		{"sudo, capitalised", "SUDO A=1 prog", "A=1 prog"},
		{"sudo, options", "sudo -n -u root A=1 prog", "A=1 prog"},
		{"sudo, end of options", "sudo -- A=1 prog", "A=1 prog"},
		{"sudo, several", "sudo A=1 B=2 prog", "A=1 B=2 prog"},
		{"sudo, an option after the assignment", "sudo A=1 -E prog", "A=1 prog"},
		{"sudo, an option with a value after it", "sudo A=1 -u root B=2 prog", "A=1 B=2 prog"},
		{"sudo, quoted", `sudo "A=x y" prog`, `A="x y" prog`},
		{"sudo, unspellable name dropped", "sudo a.b=1 A=1 prog", "A=1 prog"},
		{"sudo, then env", "sudo A=1 env B=2 prog", "A=1 B=2 prog"},
		{"sudo behind nice", "nice sudo A=1 prog", "A=1 prog"},
		{"sudo, wrapper after it is kept", "sudo A=1 nice prog", "A=1 nice prog"},
		{"sudo after a prefix assignment", "Z=0 sudo A=1 prog", "Z=0 A=1 prog"},
		{"sudo, second statement", "true; sudo A=1 prog; ls", "true; A=1 prog; ls"},
		{"sudo without an assignment", "sudo prog A=1", ""},
		{"sudo, no program", "sudo A=1", ""},
		{"sudo, only unspellable", "sudo a.b=1 prog", ""},
		{"sudo, builtin", "sudo A=1 eval 'x'", ""},
		{"sudo -s", "sudo A=1 -s", ""},
		{"doas has no such form", "doas A=1 prog", ""},

		// A name no shell prefix can spell is still an assignment to env.
		{"unspellable name dropped", "env a.b=1 A=1 prog", "A=1 prog"},
		{"computed name dropped", `env "$K=v" A=1 prog`, "A=1 prog"},

		// No assignment: env alone goes, a wrapper in front of it stays.
		{"bare", "env prog x", "prog x"},
		{"bare, absolute path", "/usr/bin/env prog x", "prog x"},
		{"bare, -i", "env -i prog", "prog"},
		{"bare, -u NAME", "env -u B prog", "prog"},
		{"bare, -iu NAME", "env -iu B prog", "prog"},
		{"bare, -C dir", "env -C /srv prog", "prog"},
		{"bare, -P path", "env -P /bin prog", "prog"},
		{"bare, --", "env -- prog", "prog"},
		{"bare, env env", "env env prog", "prog"},
		{"bare, wrapper behind", "env sudo prog", "sudo prog"},
		{"bare, wrapper in front", "sudo env prog", "sudo prog"},
		{"bare, wrapper between", "env nice env prog", "nice prog"},
		{"bare, after a prefix assignment", "A=1 env prog", "A=1 prog"},
		{"bare env, then one with an assignment", "env -i nice env A=1 prog", "A=1 prog"},
		{"assignment, then a bare env", "env A=1 nice env prog", "A=1 nice prog"},
		{"bare, then env prints", "env env A=1", "env A=1"},
		{"only unspellable", "env a.b=1 prog", "prog"},
		{"assignment is the program's operand", "env prog A=1", "prog A=1"},
		{"quoted variable is one program", `env "$BIN" x`, `"$BIN" x`},
		{"time is a program too", "env time prog", "time prog"},
		{"command is a program too (macOS)", "env command prog", "command prog"},
		{"echo is a program too", "env A=1 echo x", "A=1 echo x"},
		{"a builtin's name as an argument", "env prog eval x", "prog eval x"},
		{"a path is not the builtin", "env ./eval x", "./eval x"},
		{"an option after the program is the program's", "env prog -i", "prog -i"},

		// Not the shape: no reading.
		{"no assignment, no program", "env", ""},
		{"no program", "env A=1", ""},
		{"no program, option", "env -i A=1", ""},
		{"dash word after an assignment is the program", "env A=1 -i", "A=1 -i"},
		{"-S is out of scope", "env -S 'A=1 prog'", ""},
		{"-S in a cluster", "env -iS 'A=1 prog' A=2 prog", ""},
		{"-0 runs nothing", "env -0 A=1 prog", ""},
		{"--help runs nothing", "env --help A=1 prog", ""},
		{"unknown option", "env -Z A=1 prog", ""},
		{"ambiguous long prefix", "env --i A=1 prog", ""},
		{"computed words", `env $(cat .env) A=1 prog`, ""},
		{"computed first operand", `env $(cat .env) prog`, ""},
		{"unquoted variable", `env $VARS prog`, ""},
		{"reserved word", "env if x", ""},
		{"reserved word, assignment", "env A=1 if x", ""},
		{"builtin", "env eval 'x'", ""},
		{"builtin, quoted", `env "eval" 'x'`, ""},
		{"builtin, escaped", `env \eval 'x'`, ""},
		{"builtin behind options", "env -i -u B -- eval 'x'", ""},
		{"builtin, assignment", "env A=1 eval 'x'", ""},
		{"builtin behind a wrapper", "sudo env A=1 eval 'x'", ""},
		{"builtin after a second env", "env A=1 env eval 'x'", "A=1 env eval 'x'"},
		{"dot", "env . ./x", ""},
		{"zsh builtin", "env setopt x", ""},
		{"zsh builtin, assignment", "env A=1 zmodload x", ""},
		{"zsh precommand word", "env noglob prog", ""},
		{"-S without an assignment", "env -S 'prog x'", ""},
		{"-0 without an assignment", "env -0 prog", ""},
		{"piped print", "env | grep X", ""},
		{"relative ./env is a script", "./env A=1 prog", ""},
		{"text, not a command", "echo 'env A=1 prog'", ""},
		{"plain prefix", "A=1 prog", ""},
		{"another program", "envoy A=1 prog", ""},
		{"does not parse", "env A=1 prog )", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EnvAssignmentPrefix(tc.cmd); got != tc.want {
				t.Errorf("EnvAssignmentPrefix(%q) = %q, want %q", tc.cmd, got, tc.want)
			}
		})
	}
}

// The byte-scan gate may only refuse a command that has no reading: with the
// gate out of the way, every refused spelling of the table still gives "".
func TestMayRunThroughEnv(t *testing.T) {
	for _, c := range []string{"env A=1 p", `e"n"v A=1 p`, `e\nv A=1 p`, "ENV A=1 p", "x;/usr/bin/env\tA=1 p", "env p", "/usr/bin/env p", "e\\\nnv p", "(env p)", "sudo A=1 p", "/usr/bin/sudo A=1 p", "SUDO A=1 p", `s"ud"o A=1 p`} {
		if !mayRunThroughEnv(c) {
			t.Errorf("gate refuses %q, which has a reading", c)
		}
	}
	for _, c := range []string{"", "ls", "env", "A=1 env", "environment=1 p", "venv/bin/p --a=1", "cat .env x", "source venv x", "printenv x", "pyenv x", "a=env x", "sudo p", "A=1 sudo p", "pseudo A=1", "sudoers A=1", "sudo.d A=1"} {
		if mayRunThroughEnv(c) {
			t.Errorf("gate admits %q: it pays a parse for nothing", c)
		}
	}
}

// A long chain is read in one pass: every statement is rewritten and nothing
// else is touched.
func TestEnvAssignmentPrefix_LongChain(t *testing.T) {
	const n = 400
	in := strings.Repeat("env -i A=1 prog x; ", n)
	if got, want := EnvAssignmentPrefix(in), strings.Repeat("A=1 prog x; ", n); got != want {
		t.Fatalf("chain of %d: got %d bytes, want %d", n, len(got), len(want))
	}
}
