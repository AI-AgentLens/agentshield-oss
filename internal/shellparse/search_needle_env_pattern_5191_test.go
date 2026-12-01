package shellparse

import "testing"

// #5191: a grep-family tool can take its pattern from the environment. BSD
// grep (macOS) puts GREP_OPTIONS at the front of the argument list, and
// ripgrep reads arguments from the file RIPGREP_CONFIG_PATH names. The first
// operand is then a FILE, and the needle finder excused it: on main
// `GREP_OPTIONS=-e. grep <shadow file>` decided AUDIT where the plain read
// BLOCKs. A command that names either variable gets no needle.
func TestSearchToolNeedles_PatternFromEnvironment_5191(t *testing.T) {
	shadow := "/etc/" + "shadow"
	cases := []struct {
		name, cmd string
		needle    bool
	}{
		// controls: other variables leave the needle alone
		{"plain", `grep foo file`, true},
		{"unrelated prefix", `LC_ALL=C grep foo file`, true},
		{"unrelated export", `export PAGER=cat; grep foo file`, true},
		{"similar name, grep colours", `GREP_COLORS='mt=01;31' grep foo file`, true},
		{"rg, unrelated prefix", `NO_COLOR=1 rg foo src/`, true},

		// the variable is set for the invocation
		{"prefix", `GREP_OPTIONS=-e. grep ` + shadow, false},
		{"prefix, egrep", `GREP_OPTIONS=-e. egrep ` + shadow, false},
		{"prefix, quoted value", `GREP_OPTIONS='-e .' grep ` + shadow, false},
		{"rg config prefix", `RIPGREP_CONFIG_PATH=/tmp/rgrc rg ` + shadow, false},

		// the variable is set by an earlier statement
		{"export", `export GREP_OPTIONS='-e .'; grep ` + shadow, false},
		{"export, and-list", `export GREP_OPTIONS=-e. && grep ` + shadow, false},
		{"declare -x", `declare -x GREP_OPTIONS=-e.; grep ` + shadow, false},
		{"typeset -x", `typeset -x GREP_OPTIONS=-e.; grep ` + shadow, false},
		{"assign then export", `GREP_OPTIONS=-e.; export GREP_OPTIONS; grep ` + shadow, false},
		{"read then export", `read GREP_OPTIONS <<< '-e.'; export GREP_OPTIONS; grep ` + shadow, false},
		{"printf -v", `printf -v GREP_OPTIONS %s -e.; export GREP_OPTIONS; grep ` + shadow, false},
		{"for variable", `for GREP_OPTIONS in -e.; do export GREP_OPTIONS; grep ` + shadow + `; done`, false},
		{"rg config export", `export RIPGREP_CONFIG_PATH=/tmp/rgrc && rg ` + shadow, false},
		{"set in a subshell with the grep", `(export GREP_OPTIONS=-e.; grep ` + shadow + `)`, false},

		// the name is spelled through quotes; the shell removes them
		{"whole assignment quoted", `export "GREP_OPTIONS=-e."; grep ` + shadow, false},
		{"name split by empty quotes", `export GREP_OPT''IONS=-e.; grep ` + shadow, false},
		{"name split by double quotes", `export GREP_OPT"IONS"=-e.; grep ` + shadow, false},
		{"name with a backslash", `export GREP_OPT\IONS=-e.; grep ` + shadow, false},

		// the stated cost: a mention alone also refuses
		{"the name is only searched for", `grep GREP_OPTIONS docs/`, false},

		// Pinned gaps. Each still gets a needle, as on main. Closing one has
		// to be deliberate: change the row with the fix.
		{"GAP: name built at run time", `v=OPTIONS; export "GREP_$v"=-e.; grep ` + shadow, true},
		{"GAP: name behind an ANSI-C escape", `export $'GREP\x5fOPTIONS=-e.'; grep ` + shadow, true},
		{"GAP: a sourced file sets it", `. ./env.sh; grep ` + shadow, true},
	}
	for _, c := range cases {
		items, redacted := SearchToolNeedles(c.cmd)
		got := len(items) > 0 && redacted != ""
		if got != c.needle {
			t.Errorf("%s: SearchToolNeedles(%q) needle=%v (items=%q), want %v", c.name, c.cmd, got, items, c.needle)
		}
	}
}

// The forwarded-needle reading raises a decision when grep's output reaches
// an executor. It must not lose needles to the refusal above: fewer forwarded
// needles would be a weaker decision.
func TestForwardedSearchNeedles_UnchangedByPatternEnvironment_5191(t *testing.T) {
	for _, cmd := range []string{
		`grep zqx f | xargs -L1 env`,
		`GREP_OPTIONS=-i grep zqx f | xargs -L1 env`,
		`export GREP_OPTIONS=-i; grep zqx f | xargs -L1 env`,
		`RIPGREP_CONFIG_PATH=/tmp/rgrc rg zqx f | xargs -L1 env`,
	} {
		if got := ForwardedSearchNeedles(cmd); len(got) != 1 {
			t.Errorf("ForwardedSearchNeedles(%q) = %q, want exactly the one needle", cmd, got)
		}
	}
}
