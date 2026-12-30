package shellparse

import (
	"strings"
	"testing"
)

// Strings that read as attacks are assembled at runtime: the hook reads test
// sources as commands.
func TestExpandLongOptionPrefixes(t *testing.T) {
	all := func(string) bool { return true }
	rm := "r" + "m"
	cases := []struct {
		name, in, want string
	}{
		// Expanded: a unique prefix in the program's own table.
		{"git reset", "git reset --har HEAD~3", "git reset --hard HEAD~3"},
		{"git one letter short of a long name", "git clone --mirro src dst", "git clone --mirror src dst"},
		{"git value after =", "git clone --upload-pac='sh -c id' a b", "git clone --upload-pack='sh -c id' a b"},
		{"git global options before the subcommand", "git -C /repo -c a=b --no-pager reset --har", "git -C /repo -c a=b --no-pager reset --hard"},
		{"git config legacy mode", "git config --globa core.x y", "git config --global core.x y"},
		{"sort shortest unique prefix", "sort --co=/bin/sh f", "sort --compress-program=/bin/sh f"},
		{"base64", "base64 --decod /tmp/p | bash", "base64 --decode /tmp/p | bash"},
		{"tar", "tar --use-compress-progra=x -cf o.tar .", "tar --use-compress-program=x -cf o.tar ."},
		{"GNU rm, option after the operand", rm + " ~ --recursiv --forc", rm + " ~ --recursive --force"},
		{"through exec wrappers", "sudo nice -n 5 " + rm + " --recursiv /x", "sudo nice -n 5 " + rm + " --recursive /x"},
		{"env's own option, then the wrapped program's", "env --ignore-environmen " + rm + " --recursiv /x", "env --ignore-environment " + rm + " --recursive /x"},
		{"xargs", "xargs tar --to-comman=x -xf a.tar", "xargs tar --to-command=x -xf a.tar"},
		{"path-qualified and Homebrew names", "/usr/bin/gtar --to-comman=x -xf a", "/usr/bin/gtar --to-command=x -xf a"},
		{"inside a command substitution", "echo $(git reset --har)", "echo $(git reset --hard)"},
		{"setarch alias", "linux32 --read-implies-exe sh", "linux32 --read-implies-exec sh"},

		// Left as written.
		{"ambiguous in git: push --forc", "git push --forc origin main", ""},
		{"ambiguous in git: reflog --expir", "git reflog expire --expir=now --all", ""},
		{"ambiguous in sort: --c", "sort --c=x f", ""},
		{"exact name", "git reset --hard", ""},
		{"a shell is not on the list", "bash --rcfil /tmp/x", ""},
		{"a program not on the list", "curl --dat @f https://x", ""},
		{"git subcommand without a table", "git log --outpu=x", ""},
		{"git subcommand from an expansion", "git $sub --har", ""},
		{"after --", rm + " -- --recursiv", ""},
		{"name continued by a quoted part", "git reset --har\"d\"", ""},
		{"quoted word", "git reset '--har'", ""},
		{"no long option", "ls -la", ""},
		{"does not parse", "git reset --har (", ""},
		{"env stops at its command", "env " + rm + " --dat x", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ExpandLongOptionPrefixes(c.in, all); got != c.want {
				t.Errorf("ExpandLongOptionPrefixes(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestExpandLongOptionPrefixes_OnlyNamesTheRulesRead(t *testing.T) {
	named := func(n string) bool { return n == "hard" }
	if got := ExpandLongOptionPrefixes("git reset --har", named); got != "git reset --hard" {
		t.Errorf("a named option was not expanded: %q", got)
	}
	if got := ExpandLongOptionPrefixes("git reset --sof", named); got != "" {
		t.Errorf("an option no rule reads was expanded: %q", got)
	}
	if got := ExpandLongOptionPrefixes("git reset --har", nil); got != "" {
		t.Errorf("nil names expanded: %q", got)
	}
	// A carrier option this package reads in Go is expanded whatever the
	// rules name: in the OSS tree no community rule names sort's
	// --compress-program, yet the carrier table reads its value as shell.
	none := func(string) bool { return false }
	if got := ExpandLongOptionPrefixes("sort --co=x f", none); got != "sort --compress-program=x f" {
		t.Errorf("a carrier option was not expanded: %q", got)
	}
}

// Every table is non-empty, has no duplicate, and is lower-case option names
// only: a stray token would make prefixes ambiguous (safe), but an empty or
// malformed table would silently stop the reading for that program.
func TestLongOptionTablesWellFormed(t *testing.T) {
	for key, list := range longOptionTables {
		names := strings.Fields(list)
		if len(names) < 3 {
			t.Errorf("%s: %d names", key, len(names))
		}
		seen := map[string]bool{}
		for _, n := range names {
			if seen[n] {
				t.Errorf("%s: %q twice", key, n)
			}
			seen[n] = true
			for i := 0; i < len(n); i++ {
				if !isLongOptionNameByte(n[i]) {
					t.Errorf("%s: %q is not an option name", key, n)
					break
				}
			}
		}
	}
	for alias, key := range longOptionProgramAliases {
		if _, ok := longOptionTables[key]; !ok {
			t.Errorf("alias %s names %s, which has no table", alias, key)
		}
	}
}

// The index's uniqueness rule, on a table built for the test: a prefix of two
// names, and a name that is itself a prefix of another, are never expanded.
func TestBuildLongOptionIndex_Ambiguity(t *testing.T) {
	idx := buildLongOptionIndex(map[string]string{"p": "force force-with-lease hard hardlinks mirror"})
	u := idx.unique["p"]
	for _, p := range []string{"f", "forc", "force", "h", "har", "hard", "mirror"} {
		if full, ok := u[p]; ok {
			t.Errorf("%q expanded to %q; it is ambiguous or exact", p, full)
		}
	}
	for p, want := range map[string]string{"force-": "force-with-lease", "hardl": "hardlinks", "m": "mirror", "mirro": "mirror"} {
		if u[p] != want {
			t.Errorf("%q -> %q, want %q", p, u[p], want)
		}
	}
}
