package shellparse

import "testing"

// TestZshDivergentReading pins the text ZshDivergentReading writes for the
// zsh spellings the bash parser accepts with another meaning (#5377, #5378),
// and the shapes it leaves alone. Program words are benign stand-ins: the
// decision-level rows are in internal/policy and internal/analyzer.
func TestZshDivergentReading(t *testing.T) {
	rows := []struct{ name, in, want string }{
		// #5377: the commands hash is zsh's EQUALS lookup.
		{"commands short", `$commands[zzprog] -a /x`, `zzprog -a /x`},
		{"commands braced", `${commands[zzprog]} -a /x`, `zzprog -a /x`},
		{"commands dquoted", `"$commands[zzprog]" -a /x`, `"zzprog" -a /x`},
		{"commands dquoted braced", `"${commands[zzprog]}" -a`, `"zzprog" -a`},
		{"commands after a pipe", `cat f | $commands[zzsh]`, `cat f | zzsh`},
		{"commands after a wrapper", `sudo $commands[zzprog] -a`, `sudo zzprog -a`},
		{"commands as an argument", `echo $commands[zzprog]`, `echo zzprog`},
		{"commands with a path", `$commands[zz.prog-1] x`, `zz.prog-1 x`},
		// #5378: unbraced option prefixes.
		{"split", `x='zzprog -a /'; $=x`, `x='zzprog -a /'; $x`},
		{"glob", `x=zzprog; $~x -a /`, `x=zzprog; $x -a /`},
		{"rcexpand", `x=zzprog; $^x -a /`, `x=zzprog; $x -a /`},
		{"split after a pipe", `s=zzsh; cat f | $=s`, `s=zzsh; cat f | $s`},
		{"split in double quotes still splits", `x='zzprog -a'; "$=x"`, `x='zzprog -a'; ""$x""`},
		{"split in cmd subst in double quotes", `x='a b'; echo "$(zzprog $=x)"`, `x='a b'; echo "$(zzprog $x)"`},
		// #5378: an array expanded unquoted.
		{"array", `x=(zzprog -a /); $x`, `x=(zzprog -a /); "${x[@]}"`},
		{"array braced", `x=(zzprog -a /); ${x}`, `x=(zzprog -a /); "${x[@]}"`},
		{"array append", `x=(zzprog); x+=(-a /); $x`, `x=(zzprog); x+=(-a /); "${x[@]}"`},
		{"array scalar append keeps array", `x=(zzprog -a); x+=/; $x`, `x=(zzprog -a); x+=/; "${x[@]}"`},
		{"array as operands", `x=(-a /); zzprog $x`, `x=(-a /); zzprog "${x[@]}"`},
		{"array after a scalar", `x=1; x=(zzprog -a); $x`, `x=1; x=(zzprog -a); "${x[@]}"`},
		{"array with split prefix", `x=(zzprog -a); $=x`, `x=(zzprog -a); "${x[@]}"`},
		// Behind a zsh-only statement: the edits are made on ZshReading's text.
		{"behind a zsh-only no-op", `: ${(U)HOME}; $commands[zzprog] -a`, `: ${HOME}; zzprog -a`},
		{"array behind a zsh-only no-op", `: ${(U)HOME}; x=(zzprog -a); $x`, `: ${HOME}; x=(zzprog -a); "${x[@]}"`},

		// A lookup the bash parser rejects (the subscript is arithmetic to
		// it), and a command neither parser accepts.
		{"commands braced, dotted name", `${commands[zz.prog]} -a /x`, `zz.prog -a /x`},
		{"commands braced, dotted name, with a split", `${commands[zz.prog]} -a; x='zzprog -a'; $=x`, `zz.prog -a; x='zzprog -a'; $x`},
		{"commands, heredoc with no body", `$commands[zzcat] > f << 'EOF'`, `zzcat > f << 'EOF'`},
		{"commands braced, heredoc with no body", `  ${commands[zzcat]} > f <<'EOF'`, `  zzcat > f <<'EOF'`},

		// Left alone.
		{"neither parses, lookup not leading", `echo "x" | $commands[zzcat] > f << 'EOF'`, ``},
		{"neither parses, glued word", `$commands[zzcat]x > f << 'EOF'`, ``},
		{"plain command", `zzprog -a /`, ``},
		{"commands expanded subscript", `$commands[$n] -a`, ``},
		{"commands quoted subscript", `$commands["zzprog"] -a`, ``},
		{"commands with an operator", `${commands[zzprog]:-x} -a`, ``},
		{"commands in single quotes", `echo '$commands[zzprog]'`, ``},
		{"other array subscript", `$x[1] -a`, ``},
		{"scalar", `x='zzprog -a'; $x`, ``},
		{"array quoted", `x=(zzprog -a); "$x"`, ``},
		{"array reassigned scalar", `x=(zzprog -a); x=zzprog; $x`, ``},
		{"array used before assignment", `$x; x=(zzprog -a)`, ``},
		{"array for-loop var", `x=(a b); for x in 1; do $x; done`, ``},
		{"array in arithmetic", `x=(1 2); echo $(( $x + 1 ))`, ``},
		{"array subscripted", `x=(zzprog -a); ${x[@]}`, ``},
		{"array in heredoc", "x=(a b); cat <<E\n$x\nE", ``},
		{"literal dollar alone", `echo $= $~ $^`, ``},
		{"bash and zsh reject", `echo "unterminated`, ``},
		{"single-quoted flags", `echo '$=x'`, ``},
		{"escaped flags", `echo \$=x`, ``},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := ZshDivergentReading(r.in, ZshReading(r.in))
			if got != r.want {
				t.Errorf("ZshDivergentReading(%q) = %q; want %q", r.in, got, r.want)
			}
			// A command neither parser accepts gets a text reading that need
			// not parse (zshLeadingLookupText); every other reading must.
			if got != "" && !parsesAsBash(got) && (parsesAsBash(r.in) || parseZshFile(r.in) != nil) {
				t.Errorf("reading %q does not parse as bash", got)
			}
		})
	}
}

// The text test in front of the zsh parse must hold for every spelling the
// reading edits, or the reading silently never runs.
func TestZshDivergentCandidateCoversEverySpelling(t *testing.T) {
	for _, s := range []string{`$commands[a]`, `${commands[a]}`, `$=x`, `$~x`, `$^x`, `x=(a)`, `x+=(a)`} {
		if !ZshDivergentCandidate(s) {
			t.Errorf("ZshDivergentCandidate(%q) = false", s)
		}
	}
	for _, s := range []string{`ls -la`, `x=1; $x`, `echo "${x}"`} {
		if ZshDivergentCandidate(s) {
			t.Errorf("ZshDivergentCandidate(%q) = true; the common command should skip the zsh parse", s)
		}
	}
}
