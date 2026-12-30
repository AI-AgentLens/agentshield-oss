package shellparse

import "testing"

// #5460: three classes of line the purity gate called pure although something
// on it runs a heredoc body, found by the #5437 rule change's review (pass 2,
// 2026-12-18; probes h1-*, h2-*, a1-* executed there with git 2.54 and bash
// 5.3). Every "impure" row decided pure on main; every control is pure on
// main and here.
func TestCommandLineIsPure_GateRound3_5460(t *testing.T) {
	execFree := func(lang, body string) bool { return true }
	const hook = "<<'EOF'\n#!/bin/sh\nprintf x > go.sum\nEOF\n"
	const note = "<<'EOF'\na[$(printf x > go.sum)]\nEOF\n"
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		// Class 1: a hook path spelled other than `.git/hooks/`.
		{"h1: .git/./hooks, then commit", "cat > .git/./hooks/pre-commit " + hook + "chmod +x .git/./hooks/pre-commit\ngit commit -q --allow-empty -m wip", false},
		{"h1v: .git//hooks", "cat > .git//hooks/pre-commit " + hook + "git commit -q --allow-empty -m wip", false},
		{"h1v: .git/objects/../hooks", "cat > .git/objects/../hooks/pre-commit " + hook + "git commit -q --allow-empty -m wip", false},
		{"h1v-noexec: .git/./hooks alone", "cat > .git/./hooks/pre-commit " + hook, false},
		{"append to .git/./hooks", "cat >> .git/./hooks/post-checkout " + hook, false},
		{"control: tee into .git/./hooks was impure on main (a .git segment)", "tee .git/./hooks/post-checkout " + hook, false},
		// Class 2: a hook in a git directory not named .git.
		{"h2: bare repository pre-receive, then push", "git init -q --bare r\ncat > r/hooks/pre-receive " + hook + "chmod +x r/hooks/pre-receive\ngit push -q r HEAD:refs/heads/x", false},
		{"h2v: --git-dir, then commit", "git init -q --bare r\ncat > r/hooks/pre-commit " + hook + "git --git-dir=r --work-tree=. commit -q --allow-empty -m wip", false},
		{"h2v-noexec: bare hook alone", "git init -q --bare r\ncat > r/hooks/pre-receive " + hook, false},
		{"relative hooks/ from inside a git dir", "cat > hooks/post-update " + hook, false},
		{"a shared hooks directory (core.hooksPath)", "cat > tools/hooks/commit-msg " + hook, false},
		{"bare hook, case folded (APFS)", "cat > R/HOOKS/PRE-PUSH " + hook, false},
		{"bare hook, uncleaned", "cat > r/./hooks//update " + hook, false},
		{"cp into a bare hooks directory", "cat > pre-receive " + hook + "cp pre-receive r/hooks", false},
		{"every githooks(5) name: fsmonitor-watchman", "cat > r/hooks/fsmonitor-watchman " + hook, false},
		{"every githooks(5) name: p4-pre-submit", "cat > r/hooks/p4-pre-submit " + hook, false},
		// Class 3: a value read back from the body, then arithmetic.
		{"a1: read from the file, then $((x))", "cat > n.txt " + note + "read -r x < n.txt\necho $((x))", false},
		{"a1v: assigned from a substitution, then (( x ))", "x=$(cat " + note + ")\n(( x ))", false},
		{"mapfile, then a subscript", "cat > n.txt " + note + "mapfile -t a < n.txt\necho \"${b[a]}\"", false},
		{"readarray, then let", "cat > n.txt " + note + "readarray a < n.txt\nlet y=a", false},
		{"read, then [[ -eq ]]", "cat > n.txt " + note + "read -r x < n.txt\n[[ $x -eq 1 ]]", false},
		{"read, then for (( ))", "cat > n.txt " + note + "read -r x < n.txt\nfor ((i=0; i<x; i++)); do :; done", false},
		{"read, then a slice offset", "cat > n.txt " + note + "read -r x < n.txt\necho \"${s:x}\"", false},
		{"read, then an assignment subscript", "cat > n.txt " + note + "read -r x < n.txt\nb[x]=1", false},
		{"read, then $[ ]", "cat > n.txt " + note + "read -r x < n.txt\necho $[x]", false},
		{"read into an integer variable", "cat > n.txt " + note + "declare -i x\nread -r x < n.txt", false},
		{"local -ai", "cat > n.txt " + note + "local -ai x\nread -r x < n.txt", false},
		{"for over a substitution, then $(( ))", "cat > n.txt " + note + "for x in $(cat n.txt); do echo $((x)); done", false},
		{"read from the heredoc itself", "read -r x " + note + "echo $((x))", false},
		{"$x in the expression", "cat > n.txt " + note + "read -r x < n.txt\necho $(($x+1))", false},

		// Controls.
		{"control: h0 canonical hook is already impure on main", "cat > .git/hooks/pre-commit " + hook, false},
		{"control: a file in a React hooks directory", "cat > src/hooks/useAuth.ts " + hook, true},
		{"control: a hook name outside a hooks directory", "cat > docs/pre-commit " + hook, true},
		{"control: a hooks directory note", "cat > hooks/README.md " + hook, true},
		{"control: a hook name with an extension", "cat > hooks/pre-commit.sample.md " + hook, true},
		{"control: reading a bare hook", "cat r/hooks/pre-receive; cat > notes.md " + hook, true},
		{"control: a1v-noexec, the note alone", "cat > n.txt " + note, true},
		{"control: read, no arithmetic", "cat > n.txt " + note + "read -r x < n.txt\necho \"$x\"", true},
		{"control: arithmetic, nothing read", "cat > n.txt " + note + "echo $((1+2)); ((i=3))", true},
		{"control: arithmetic on constants after read", "cat > n.txt " + note + "read -r x < n.txt\necho $((0x1f + 16#ff))", true},
		{"control: all elements of an array after read", "cat > n.txt " + note + "mapfile -t a < n.txt\necho \"${#a[@]}\" \"${a[*]}\"", true},
		{"control: [[ -eq ]] on constants after read", "cat > n.txt " + note + "read -r x < n.txt\n[[ 1 -eq 1 ]]", true},
		{"control: [ -eq ] is not arithmetic", "cat > n.txt " + note + "read -r x < n.txt\n[ \"$x\" -eq 1 ]", true},
		{"control: a literal assignment, then arithmetic", "x=5; cat > n.txt " + note + "echo $((x))", true},
		{"control: declare without -i", "cat > n.txt " + note + "declare -r x=1; read -r y < n.txt", true},
	}
	for _, tc := range cases {
		if got := CommandLineIsPure(tc.cmd, execFree); got != tc.want {
			t.Errorf("%s: CommandLineIsPure = %v, want %v\n%s", tc.name, got, tc.want, tc.cmd)
		}
	}
}
