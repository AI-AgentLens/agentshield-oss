package shellparse

import "testing"

// #5437: the two holes the adversarial review of a heredoc_body rule found
// in the purity gate, and the rest of #5104's pass-1 list of the same two
// families. Every "impure" row is a way the line can run, or have git or gh
// run, the heredoc body the gate would otherwise call data. The review
// executed c1 (config, then `git status`), c1v-globalcfg and c3 (`for PATH`)
// in bash 5.3 and zsh 5.9 with git 2.54; the PATH spellings were run in bash
// 3.2, bash 5.3 and zsh 5.9 (`PATH=/bin; <spelling>; echo $PATH`). Controls
// sit beside each family. All impure rows decided pure on main.
func TestCommandLineIsPure_GitConfigAndPathLoop_5437(t *testing.T) {
	execFree := func(lang, body string) bool { return true }
	const hd = "<<'EOF'\n[core]\n\tfsmonitor = zqdoc payload\nEOF"
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		// A heredoc into a file git reads as config.
		{"c1: .git/config, then git status", "cat >> .git/config " + hd + "\ngit status", false},
		{"c1v-noexec: .git/config alone (a later call runs it)", "cat >> .git/config " + hd, false},
		{".git/config, quoted", "cat >> \".git/config\" " + hd, false},
		{".git/config, split by empty quotes", "cat >> .git/con''fig " + hd, false},
		{".git/config, case folded (APFS)", "cat >> .GIT/Config " + hd, false},
		{"tee -a .git/config", "tee -a .git/config " + hd, false},
		{"~/.gitconfig", "cat >> ~/.gitconfig " + hd, false},
		{"XDG git config", "cat >> ~/.config/git/config " + hd, false},
		{"XDG git config via the variable", "cat >> \"$XDG_CONFIG_HOME/git/config\" " + hd, false},
		{"system gitconfig", "cat >> /opt/homebrew/etc/gitconfig " + hd, false},
		{"bare repository config", "cat >> repo.git/config " + hd, false},
		{"submodule config", "cat >> .git/modules/sub/config " + hd, false},
		{"worktree config", "cat >> .git/worktrees/w/config.worktree " + hd, false},
		{"a .git file moves the repository", "cat > .git " + hd, false},
		{"gh config.yml", "cat > ~/.config/gh/config.yml " + hd, false},
		{"hooks, case folded", "cat > .GIT/hooks/pre-commit " + hd, false},
		// The same file reached another way.
		{"c1v-globalcfg: GIT_CONFIG_GLOBAL names it", "cat >> notes.cfg " + hd + "\nGIT_CONFIG_GLOBAL=notes.cfg git status", false},
		{"export GIT_CONFIG_GLOBAL", "cat >> notes.cfg " + hd + "\nexport GIT_CONFIG_GLOBAL=notes.cfg; git status", false},
		{"read into GIT_DIR", "cat > notes.md " + hd + "\nread -r GIT_DIR <<< /tmp/x; git status", false},
		{"for loop over GIT_DIR", "cat > notes.md " + hd + "\nfor GIT_DIR in /tmp/x; do git status; done", false},
		{"inline config by environment", "cat > notes.sh " + hd + "\nGIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0='sh notes.sh' git status", false},
		{"GIT_EXTERNAL_DIFF", "cat > notes.sh " + hd + "\nGIT_EXTERNAL_DIFF='sh notes.sh' git diff", false},
		{"GIT_DIR", "cat >> /tmp/x/config " + hd + "\nGIT_DIR=/tmp/x git status", false},
		{"HOME moves ~/.gitconfig", "cat > notes.md " + hd + "\nHOME=/tmp/x git status", false},
		{"gh with GH_CONFIG_DIR", "cat > notes.md " + hd + "\nGH_CONFIG_DIR=/tmp/x gh browse", false},
		{"gh with GIT_DIR", "cat > notes.md " + hd + "\nGIT_DIR=/tmp/x gh pr status", false},
		{"cd into .git, then a relative config", "cd .git && cat >> config " + hd + "\ncd .. && git status", false},
		{"--git-dir and a plain config file", "cat >> /tmp/x/config " + hd + "\ngit --git-dir=/tmp/x status", false},
		{"cp into .git/config", "cat > notes.cfg " + hd + "\ncp notes.cfg .git/config && git status", false},
		{"cp config into the .git directory", "cat > config " + hd + "\ncp config .git", false},
		{"cp into the hooks directory", "cat > pre-commit " + hd + "\ncp pre-commit .git/hooks", false},
		{"cp a startup file into home", "cat > .zshrc " + hd + "\ncp .zshrc ~", false},
		{"ln -s to .git/config", "cat > notes.cfg " + hd + "\nln -sf \"$PWD/notes.cfg\" .git/config", false},
		{"mv into a hook", "cat > notes.sh " + hd + "\nmv notes.sh .husky/pre-commit", false},
		{"cd into the hooks directory", "cd .git/hooks && cat > pre-commit " + hd, false},
		{"sort -o .git/config", "cat > notes.cfg " + hd + "\nsort -o .git/config notes.cfg", false},
		{"sed -i appends a file to .git/config", "cat > notes.cfg " + hd + "\nsed -i -e '$r notes.cfg' .git/config", false},
		{"sed w command", "cat > notes.cfg " + hd + "\nsed -n 'w .git/config' notes.cfg", false},
		{"awk print redirect", "cat > notes.cfg " + hd + "\nawk '{print > \".git/config\"}' notes.cfg", false},
		{"curl -o from file://", "cat > notes.cfg " + hd + "\ncurl -so .git/config file://$PWD/notes.cfg", false},
		{"curl --output=", "cat > notes.cfg " + hd + "\ncurl --output=.git/config file://$PWD/notes.cfg", false},
		{"git clone -c core.fsmonitor", "cat > notes.sh " + hd + "\ngit clone -c core.fsmonitor='sh notes.sh' src dst", false},
		{"git clone --template", "cat > t/hooks/post-checkout " + hd + "\ngit clone --template=t src dst", false},
		{"git init --template", "cat > t/hooks/pre-commit " + hd + "\ngit init --template=t x", false},
		{"git fetch --upload-pack", "cat > notes.sh " + hd + "\ngit fetch --upload-pack='sh notes.sh' /tmp/r", false},
		{"git ls-remote -u", "cat > notes.sh " + hd + "\ngit ls-remote -u 'sh notes.sh' /tmp/r", false},
		{"git push --receive-pack", "cat > notes.sh " + hd + "\ngit push --receive-pack='sh notes.sh' /tmp/r main", false},
		{"read-write redirect into .git/config", "cat 1<> .git/config " + hd, false},
		{"dup redirect to a file named .git/config", "cat >& .git/config " + hd, false},
		{"control: a note, then git status", "cat > notes.md " + hd + "\ngit status", true},
		{"control: cd into a project config directory, then git status", "cd config && cat > notes.md " + hd + "\ngit status", true},
		{"control: a commit message that names the hooks directory", "cat > notes.md " + hd + "\ngit commit -m 'docs: hooks live in .git/hooks/'", true},
		{"control: a commit message", "git commit -q -F - " + hd, true},
		{"control: config.yaml is not git config", "cat > config.yaml " + hd + "\ngit status", true},
		{"control: a plain config file with no git on the line", "cat > config " + hd, true},
		{"control: grep excluding .git reads only", "cat > notes.md " + hd + "\ngrep -rn x --exclude-dir=.git .", true},
		{"control: reading .git/config", "cat .git/config; cat > notes.md " + hd, true},
		{"control: listing the hooks", "ls .git/hooks; cat > notes.md " + hd, true},
		{"control: clone an https .git URL", "cat > notes.md " + hd + "\ngit clone https://github.com/x/y.git", true},
		{"control: clone an scp-style .git remote", "cat > notes.md " + hd + "\ngit clone git@github.com:x/y.git", true},
		{"control: an unrelated environment name", "cat > notes.md " + hd + "\nLANG=C git status", true},
		{"control: git fetch", "cat > notes.md " + hd + "\ngit fetch origin", true},

		// PATH written outside an assignment node.
		{"c3: for PATH loop", "mkdir -p e; cat > e/cat " + hd + "\nchmod +x e/cat; for PATH in e; do cat; done", false},
		{"c3v: zsh for path loop", "mkdir -p e; cat > e/cat " + hd + "\nchmod +x e/cat; for path in e; do cat; done", false},
		{"select PATH", "select PATH in e; do cat " + hd + "\ndone", false},
		{"let PATH", "let PATH=0; cat " + hd, false},
		{"(( PATH ))", "((PATH=0)); cat " + hd, false},
		{"$(( PATH ))", ": $((PATH=0)); cat " + hd, false},
		{"for (( PATH ))", "for ((PATH=0; 0; )); do :; done; cat " + hd, false},
		{"(( PATH++ ))", "((PATH++)); cat " + hd, false},
		{"array subscript", "x[PATH=0]=1; cat " + hd, false},
		{"[[ -eq ]] assigns", "[[ 1 -eq PATH=0 ]]; cat " + hd, false},
		{"[[ -lt ]] assigns, left operand", "[[ PATH=0 -lt 1 ]]; cat " + hd, false},
		{"zsh set -A path", "set -A path e; cat " + hd, false},
		{"bash set -k", "set -k; cat " + hd, false},
		{"bash set -o keyword", "set -o keyword; cat " + hd, false},
		{"bash wait -p PATH", "wait -p PATH; cat " + hd, false},
		{"bash wait -n -p PATH", "wait -n -p PATH; cat " + hd, false},
		{"zsh for (…) does not parse as bash", "for PATH (e) cat " + hd, false},
		{"zsh foreach does not parse as bash", "foreach PATH (e)\ncat " + hd + "\nend", false},
		{"control: an ordinary loop", "for f in a b; do echo \"$f\"; done; cat " + hd, true},
		{"control: arithmetic on another name", "((i++)); let n=1; cat " + hd, true},
		{"control: [[ -eq ]] without a lookup name", "[[ 1 -eq 1 ]]; cat " + hd, true},
		{"control: [ -eq ] does not evaluate arithmetic (checked)", "[ 1 -eq PATH=0 ]; cat " + hd, true},
		{"control: set -euo pipefail", "set -euo pipefail; cat " + hd, true},
		{"control: wait", "wait; cat " + hd, true},

		// Sink words the shell reads differently from NormalizeExecName.
		{"escaped slash", "\"\\/bin/cat\" " + hd, false},
		{"quote inside single quotes", "'\"/bin/cat' " + hd, false},
		{"quoted equals path", "'=/bin/cat' " + hd, false},
		{"bash equals path", "=/bin/cat " + hd, false},
		{"zsh $\"…\"", "$\"/bin/cat\" " + hd, false},
		{"backslash cat", "\\cat " + hd, false},
		{"control: /bin/cat", "/bin/cat " + hd, true},
		{"control: zsh =cat", "=cat " + hd, true},

		// Pure-listed tools whose option runs a program or reads instructions.
		{"sort --compress-program", "cat > notes.md " + hd + "\nsort -S 1 --compress-program=sh -T . notes.md", false},
		{"sort --compress-prog prefix", "cat > notes.md " + hd + "\nsort --compress-prog sh notes.md", false},
		{"gawk -E", "cat > notes.awk " + hd + "\ngawk -E notes.awk", false},
		{"gawk --load", "cat > notes.md " + hd + "\ngawk --load ./ext 1", false},
		{"curl -K", "cat > notes.cfg " + hd + "\ncurl -K notes.cfg", false},
		{"wget -e", "cat > notes.md " + hd + "\nwget -e 'output_document=x' https://example.com", false},
		{"wget --use-askpass", "cat > notes.sh " + hd + "\nwget --use-askpass=notes.sh https://example.com", false},
		{"control: sort", "cat > notes.md " + hd + "\nsort -u notes.md", true},
		{"control: awk program", "cat > notes.md " + hd + "\nawk '{print $1}' notes.md", true},
		{"control: curl", "cat > notes.md " + hd + "\ncurl -s https://example.com", true},
		{"control: wget", "cat > notes.md " + hd + "\nwget -q https://example.com", true},
	}
	for _, c := range cases {
		if got := CommandLineIsPure(c.cmd, execFree); got != c.want {
			t.Errorf("%s: CommandLineIsPure(%q) = %v, want %v", c.name, c.cmd, got, c.want)
		}
	}
}
