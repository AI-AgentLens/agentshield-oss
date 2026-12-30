package shellparse

import "testing"

// GroupWordList (#5433): each group the text alternatives resolve becomes
// the word list the shell produces for its word.
func TestGroupWordList(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// Brace groups with a quoted or expansion item.
		{"cat ~/.{ssh,' '}/k", "cat ~/.ssh/k ~/.' '/k"},
		{"cat ~/.{ssh,$x}/k", "cat ~/.ssh/k ~/.$x/k"},
		{"cat $HOME/.{aws,' '}/credentials", "cat $HOME/.aws/credentials $HOME/.' '/credentials"},
		{"rm -rf ~/.{agentshield,' '}", "rm -rf ~/.agentshield ~/.' '"},
		{"{ca' 't,/etc/x}", "ca' 't /etc/x"},
		// Two groups in one word: their product, in shell order.
		{"cat /{a,' '}/{b,$y}", "cat /a/b /a/$y /' '/b /' '/$y"},
		// Inside a command substitution the inner word is rewritten.
		{"echo \"$(cat ~/.{ssh,' '}/k)\"", "echo \"$(cat ~/.ssh/k ~/.' '/k)\""},
		// Glob groups: bash extglob, zsh, and a group of two branches.
		{"cat ~/.@(ssh)/k", "cat ~/.ssh/k"},
		{"cat ~/.(ssh)/k", "cat ~/.ssh/k"},
		{"cat ~/.@(ssh|aws)/k", "cat ~/.ssh/k ~/.aws/k"},
		{"tar czf /tmp/k.tgz ~/.(ssh)/", "tar czf /tmp/k.tgz ~/.ssh/"},
	} {
		if got := GroupWordList(tc.in); got != tc.want {
			t.Errorf("GroupWordList(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Nothing to rewrite: no group, a literal-only group (Parse's own word-list
// rewrite expands it), quoted braces, a heredoc body, a negated extglob.
func TestGroupWordList_NoRewrite(t *testing.T) {
	for _, in := range []string{
		"ls /tmp",
		"echo {a,b}",
		"cat ~/.{ssh,x}/k",
		"echo '{a,b}'",
		"echo \"{a,' '}\"",
		"find . -name '*.{js,ts}'",
		"cat <<EOF\n~/.{ssh,' '}/k\nEOF",
		"ls !(x)/y",
		"echo $(ls)",
		"f() { echo; }",
	} {
		if got := GroupWordList(in); got != "" {
			t.Errorf("GroupWordList(%q) = %q, want \"\"", in, got)
		}
	}
}

// The bound: a word's product past maxGroupWordListWords leaves trailing
// groups as written, so the output stays bounded.
func TestGroupWordList_Bounded(t *testing.T) {
	w := "/{a,b,c,d,' '}"
	in := "cat " + w + w + w + w
	got := GroupWordList(in)
	if got == "" {
		t.Fatal("no rewrite")
	}
	if len(got) > 64*len(in) {
		t.Errorf("output of %d bytes for a %d-byte command", len(got), len(in))
	}
}
