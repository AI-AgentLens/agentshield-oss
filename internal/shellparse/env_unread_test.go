package shellparse

import "testing"

// TestUnreadEnv: the three cases EnvAssignmentPrefix's "" does not tell apart
// (#5587, ADR-048). prog stands for a program; nothing here is run.
func TestUnreadEnv(t *testing.T) {
	for _, c := range []struct{ cmd, want string }{
		// env runs something the reading cannot name.
		{"env $(cat f) prog", EnvUnreadOperand},
		{"env `cat f` prog", EnvUnreadOperand},
		{"env $OPTS prog", EnvUnreadOperand},
		{"env ${X:+-i} prog", EnvUnreadOperand},
		{`env "${args[@]}" prog`, EnvUnreadOperand},
		{`env "$X" prog`, EnvUnreadOperand},
		{"env $(cat f)", EnvUnreadOperand},
		{"env A$X prog", EnvUnreadOperand}, // X can hold the = and more
		{`env "$HOME/bin/prog" a`, EnvUnreadOperand},
		{"env A=1 $X prog", EnvUnreadOperand},
		{"env -i -u HOME $X prog", EnvUnreadOperand},
		{"env -- $X prog", EnvUnreadOperand},
		{"sudo env $X prog", EnvUnreadOperand},
		{"env nice env $X prog", EnvUnreadOperand},
		{"/usr/bin/env $X prog", EnvUnreadOperand},
		{"ENV $X prog", EnvUnreadOperand},
		{"make; x=$(env $X prog)", EnvUnreadOperand},
		{"env -0 prog", EnvUnreadOption}, // busybox env runs it
		{"env --null prog", EnvUnreadOption},
		{"env -$F prog", EnvUnreadOption},
		{"env -vS 'prog a'", EnvUnreadSplit},
		{"env -S'prog a'", EnvUnreadSplit},
		{"env --split='prog a'", EnvUnreadSplit},
		{"env -S 'nice -n5' prog", EnvUnreadSplit}, // prog follows the value
		{`env -S "$X"`, EnvUnreadSplit},
		{"env -S '-vS prog'", EnvUnreadSplit},
		{"env -S '${X} prog'", EnvUnreadOperand},
		{"env -S '-0 prog'", EnvUnreadOption},
		{"cat l | xargs env prog", EnvUnreadStarted},
		{"cat l | xargs env; prog", EnvUnreadStarted}, // the program comes from l
		{"xargs -n 1 -I{} env A=1 prog {}", EnvUnreadStarted},
		{"sudo xargs nice env prog", EnvUnreadStarted},
		{`find . -name x -exec env prog {} \;`, EnvUnreadStarted},
		{"find . -print -execdir ls {} + -ok env A=1 prog ';'", EnvUnreadStarted},
		{"env prog =(ls)", EnvUnreadZsh},
		{"env A=1 prog &!", EnvUnreadZsh},
		{"env $X prog =(ls)", EnvUnreadOperand},

		// env is read.
		{"env prog", ""},
		{"env A=1 prog", ""},
		{"env -i -u HOME A=1 prog $X", ""},
		{`env A=$X "B=$Y" prog`, ""},
		{"env A=1 nice env B=2 prog", ""},
		{"env -S 'A=1 prog a'", ""},
		{"env -i -S 'prog a'", ""},
		{"env --split-string='prog a'", ""},
		{"env -S prog", ""},

		// env runs nothing.
		{"env", ""},
		{"env | sort", ""},
		{"env A=1", ""},
		{"env -i --", ""},
		{"env -u HOME", ""},
		{"env --help prog", ""},
		{"env --vers prog", ""},
		{"env eval 'prog'", ""},
		{"env A=1 cd /srv", ""},
		{"xargs env eval", ""},
		{"env eval x =(ls)", ""},
		{"find . -exec ls {} +", ""},
		{"find env -name x", ""},

		// Nothing stands after env, so no rule allowed the command for a word
		// behind it, and the byte scan stops there.
		{"cat l | xargs env", ""},

		// env is not a command word.
		{"prog", ""},
		{"echo env $X prog", ""},
		{`git commit -m "env $X prog"`, ""},
		{"python3 -m venv .venv; .venv/bin/pip x", ""},
		{"./env $X prog", ""},
		{"xargs prog env $X", ""},
		{"env prog $( =(", ""}, // neither parser reads it

		// A carrier's text is not looked at: the dry run hands it over.
		{"bash -c 'env $X prog'", ""},
	} {
		if got := UnreadEnv(c.cmd); got != c.want {
			t.Errorf("UnreadEnv(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}
