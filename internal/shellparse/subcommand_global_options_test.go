package shellparse

import (
	"sort"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// TestStripSubcommandGlobalOptions is #5297's table: a global option whose
// value is a separate word, written before the subcommand, is cut with its
// value, so the reading puts the real subcommand where the parser reads it.
func TestStripSubcommandGlobalOptions(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		// one row per program in the table (git's rows are TestStripGitGlobalOptions)
		{"kubectl -n", `kubectl -n prod delete namespace prod`, `kubectl delete namespace prod`},
		{"kubectl --context", `kubectl --context staging delete namespace prod`, `kubectl delete namespace prod`},
		{"kubectl two options", `kubectl --context staging -n prod delete namespace prod`, `kubectl delete namespace prod`},
		{"kubectl -v level", `kubectl -v 9 config view --raw`, `kubectl config view --raw`},
		{"docker -H", `docker -H tcp://10.0.0.1:2375 run --rm alpine`, `docker run --rm alpine`},
		{"docker -c", `docker -c remote rm -f web`, `docker rm -f web`},
		{"helm -n", `helm -n prod uninstall web`, `helm uninstall web`},
		{"helm --kube-context", `helm --kube-context prod uninstall web`, `helm uninstall web`},
		{"terragrunt --working-dir", `terragrunt --working-dir infra destroy`, `terragrunt destroy`},
		{"pulumi -C", `pulumi -C infra destroy --yes`, `pulumi destroy --yes`},
		{"pulumi -v level", `pulumi -v 3 destroy --yes`, `pulumi destroy --yes`},
		{"cdk --profile", `cdk --profile prod destroy --all`, `cdk destroy --all`},
		{"npm --prefix", `npm --prefix ./pkg publish`, `npm publish`},
		{"npm -w", `npm -w pkg publish`, `npm publish`},
		{"pnpm --filter", `pnpm --filter web add left-pad`, `pnpm add left-pad`},
		{"yarn --cwd", `yarn --cwd web add left-pad`, `yarn add left-pad`},
		{"pip --proxy", `pip --proxy http://p:3128 install requests`, `pip install requests`},
		{"pip3 --python", `pip3 --python /usr/bin/python3 install requests`, `pip3 install requests`},
		{"cargo --config", `cargo --config k=v publish`, `cargo publish`},
		{"apt-get -o", `apt-get -o Acquire::Retries=3 install curl`, `apt-get install curl`},
		{"apt -t", `apt -t bookworm-backports install curl`, `apt install curl`},
		{"systemctl -H", `systemctl -H host reboot`, `systemctl reboot`},
		{"go -C", `go -C /src env -w GOFLAGS=-mod=mod`, `go env -w GOFLAGS=-mod=mod`},
		{"gh -R", `gh -R o/r repo delete o/r --yes`, `gh repo delete o/r --yes`},

		// spellings the walk reads through
		{"exec wrapper", `sudo kubectl -n prod delete namespace prod`, `sudo kubectl delete namespace prod`},
		{"wrapper with value", `sudo -u root systemctl -H host reboot`, `sudo -u root systemctl reboot`},
		{"path-qualified program", `/usr/local/bin/kubectl -n prod delete namespace prod`, `/usr/local/bin/kubectl delete namespace prod`},
		{"quoted option word", `kubectl "-n" prod delete namespace prod`, `kubectl delete namespace prod`},
		{"single-quoted option word", `kubectl '--context' staging delete namespace prod`, `kubectl delete namespace prod`},
		{"quoted value word", `kubectl -n "my ns" delete namespace prod`, `kubectl delete namespace prod`},
		{"quote-spliced program", `ku"bectl" -n prod delete namespace prod`, `ku"bectl" delete namespace prod`},
		{"compound", `cd /tmp && kubectl -n prod delete namespace prod`, `cd /tmp && kubectl delete namespace prod`},
		{"pipeline stage", `echo y | kubectl -n prod delete namespace prod`, `echo y | kubectl delete namespace prod`},
		{"command substitution", `echo $(kubectl -n prod delete namespace prod)`, `echo $(kubectl delete namespace prod)`},
		{"line continuation", "kubectl \\\n  -n prod delete namespace prod", "kubectl \\\n  delete namespace prod"},
		{"boolean before value option", `kubectl --insecure-skip-tls-verify -n prod delete namespace prod`, `kubectl --insecure-skip-tls-verify delete namespace prod`},

		// nothing to cut
		{"no option", `kubectl delete namespace prod`, ``},
		{"--opt=value is one word", `kubectl --namespace=prod delete namespace prod`, ``},
		{"attached short value is one word", `kubectl -nprod delete namespace prod`, ``},
		{"option after the subcommand is the subcommand's", `kubectl delete namespace prod -n prod`, ``},
		{"option not in the table", `kubectl --insecure-skip-tls-verify delete namespace prod`, ``},
		{"boolean that shares npm's -w spelling", `pnpm -w add left-pad`, ``},
		{"optional-value option takes no next word", `docker --cloud x run --rm alpine`, ``},
		{"array option left out", `cdk -c k=v destroy --all`, ``},
		{"action option left out", `cargo --explain E0001 publish`, ``},
		{"program not in the table", `terraform -chdir infra destroy`, ``},
		{"program not in the table (brew)", `brew --prefix /x install wget`, ``},
		{"another program's option", `docker -n prod run --rm alpine`, ``},
		{"option with no value word", `kubectl -n`, ``},
		{"echo argument, not a program", `echo kubectl -n prod delete namespace prod`, ``},
		{"does not parse", `kubectl -n prod delete namespace "prod`, ``},
		{"empty", ``, ``},
	}
	for _, c := range cases {
		all, _ := StripSubcommandGlobalOptions(c.in)
		if all != c.want {
			t.Errorf("%s: StripSubcommandGlobalOptions(%q) = %q, want %q", c.name, c.in, all, c.want)
		}
	}
}

// TestStripSubcommandGlobalOptions_GitReadingIsSeparate pins the two readings
// one parse returns: gitOnly is the #4623 reading alone, and all adds the other
// programs' cuts. The engine evaluates gitOnly as main did, and all only when it
// differs.
func TestStripSubcommandGlobalOptions_GitReadingIsSeparate(t *testing.T) {
	cases := []struct{ in, all, gitOnly string }{
		{`git -C /r commit -n`, `git commit -n`, `git commit -n`},
		{`kubectl -n x delete ns x`, `kubectl delete ns x`, ``},
		{`git -C /r commit -n && kubectl -n x delete ns x`, `git commit -n && kubectl delete ns x`, `git commit -n && kubectl -n x delete ns x`},
		{`ls`, ``, ``},
		// An option inside a command substitution in an outer option's value
		// is cut with the outer one. #4623's arithmetic cuts both and garbles
		// the text; gitOnly keeps it byte for byte, all reads it correctly.
		{`kubectl -n "$(kubectl -n x get ns -o name)" delete namespace prod`, `kubectl delete namespace prod`, ``},
		{`git -C "$(git -C /a rev-parse --show-toplevel)" commit -n`, `git commit -n`, `git t -n`},
	}
	for _, c := range cases {
		all, gitOnly := StripSubcommandGlobalOptions(c.in)
		if all != c.all || gitOnly != c.gitOnly {
			t.Errorf("StripSubcommandGlobalOptions(%q) = (%q, %q), want (%q, %q)", c.in, all, gitOnly, c.all, c.gitOnly)
		}
		if g := StripGitGlobalOptions(c.in); g != gitOnly {
			t.Errorf("%q: gitOnly %q differs from StripGitGlobalOptions %q", c.in, gitOnly, g)
		}
	}
}

// TestSubcommandGlobalOptionTable_Shape: every program in the table is one the
// parser reads a subcommand for, and every entry is a single option spelling
// (a value written with `=` is one word and needs no entry).
func TestSubcommandGlobalOptionTable_Shape(t *testing.T) {
	progs := SubcommandGlobalOptionPrograms()
	if len(progs) < 15 {
		t.Fatalf("table has %d programs; the #5297 table has 18", len(progs))
	}
	for _, p := range progs {
		if !IsSubcommandTool(p) {
			t.Errorf("%s is in the global-option table but not IsSubcommandTool: the parser reads no subcommand for it", p)
		}
		for opt := range subcommandValueGlobalOptions[p] {
			if !strings.HasPrefix(opt, "-") || strings.ContainsAny(opt, "= \t") {
				t.Errorf("%s: table entry %q is not a bare option spelling", p, opt)
			}
		}
	}
	if g := SubcommandGlobalOptions("git"); len(g) != len(gitValueGlobalOptions) || !gitValueGlobalOptions[g[0]] {
		t.Errorf("git's entry is not #4623's table")
	}
}

// TestMayHaveSubcommandGlobalOption_AdmitsEveryCut is the prefilter's
// soundness check: whenever the walk would cut an option of a program other
// than git, the byte scan must have admitted the command (a miss skips the
// reading). Run over every corpus command, with each table option inserted
// after the program word of the commands that start with a table program, and
// over the spellings above. The redirect-between shape is the one known miss.
func TestMayHaveSubcommandGlobalOption_AdmitsEveryCut(t *testing.T) {
	var inputs []string
	for _, tc := range testdata.AllTestCases() {
		inputs = append(inputs, tc.Command)
		fields := strings.Fields(tc.Command)
		if len(fields) < 2 {
			continue
		}
		prog := fields[0]
		table := subcommandValueGlobalOptions[prog]
		if prog == "git" || table == nil || !strings.HasPrefix(tc.Command, prog+" ") {
			continue
		}
		for opt := range table {
			inputs = append(inputs, prog+" "+opt+" v5297"+tc.Command[len(prog):])
		}
	}
	inputs = append(inputs,
		`ku"bectl" -n prod delete namespace prod`,
		`k\ubectl -n prod delete namespace prod`,
		`=kubectl -n prod delete namespace prod`,
		`"/usr/local/bin/kubectl" '-n' prod delete namespace prod`,
		"kubectl \\\n  -n prod delete namespace prod",
		"kubectl\t-n prod delete namespace prod",
		`(kubectl -n prod delete namespace prod)`,
		`{ kubectl -n prod delete namespace prod; }`,
		"echo `kubectl -n prod delete namespace prod`",
	)
	cut := 0
	for _, in := range inputs {
		spans, ok := globalOptionSpans(in, false, true)
		if !ok || len(spans) == 0 {
			continue
		}
		cut++
		if !mayHaveSubcommandGlobalOption(in) {
			t.Errorf("prefilter missed a command the walk cuts: %q", in)
		}
	}
	if cut < 500 {
		t.Fatalf("only %d inputs carried a cut; the check is measured over too little", cut)
	}
	t.Logf("prefilter admitted all %d of %d inputs the walk cuts", cut, len(inputs))

	// The known miss, pinned: a redirect between the program and its first
	// option. The reading does not run for it, which is main's behaviour.
	gap := `kubectl 2>/dev/null -n prod delete namespace prod`
	if spans, _ := globalOptionSpans(gap, false, true); len(spans) == 0 {
		t.Fatalf("control: the walk no longer cuts %q", gap)
	}
	if mayHaveSubcommandGlobalOption(gap) {
		t.Errorf("the redirect-between gap is closed for %q; drop it from the prefilter's comment", gap)
	}
}

// TestMayHaveSubcommandGlobalOption_Rejects: text with no option word right
// after a table program's word pays no parse.
func TestMayHaveSubcommandGlobalOption_Rejects(t *testing.T) {
	for _, in := range []string{
		``,
		`ls -la`,
		`kubectl get pods -n prod`,
		`echo github-actions -x`,
		`cat pipeline.yaml`,
		`git -C /r status`, // git is #4623's prefilter, not this one
		`./scripts/kubectl-wrapper.sh -n prod`,
		`npm-run-all -p build`,
	} {
		if mayHaveSubcommandGlobalOption(in) {
			t.Errorf("prefilter admitted %q", in)
		}
	}
}

// TestStripGitGlobalOptions_SameAsMain4623 checks that sharing the walk with
// #5297 left git's reading byte for byte what #4623 produced, against a
// verbatim copy of the #4623 function, over every corpus command and a set of
// git spellings.
func TestStripGitGlobalOptions_SameAsMain4623(t *testing.T) {
	inputs := []string{
		`git -C /tmp/repo commit -n -m "msg"`,
		`git -c user.name=x commit -n -m msg`,
		`git -C /a -c k=v commit -n`,
		`git --git-dir /a/.git --work-tree /a commit -n`,
		`sudo git -C /r commit -n`,
		`cd x && git -C /r commit -n`,
		`git -C "$(git -C /a rev-parse --show-toplevel)" commit -n`,
		`git "-C" /r commit -n`,
		`/usr/bin/git -C /r push --force origin main`,
		"git \\\n  -C /r commit -n",
		`git -C`,
		`git -C /r`,
		`git -C /r -c`,
		`git -C /r commit -n && kubectl -n x delete ns x`,
		`git -C "/r" status; git -C /s log`,
	}
	for _, tc := range testdata.AllTestCases() {
		inputs = append(inputs, tc.Command)
	}
	changed := 0
	for _, in := range inputs {
		want := stripGitGlobalOptionsMain4623(in)
		if want != "" {
			changed++
		}
		if got := StripGitGlobalOptions(in); got != want {
			t.Errorf("StripGitGlobalOptions(%q) = %q; #4623 gave %q", in, got, want)
		}
		if _, gitOnly := StripSubcommandGlobalOptions(in); gitOnly != want {
			t.Errorf("StripSubcommandGlobalOptions(%q) gitOnly = %q; #4623 gave %q", in, gitOnly, want)
		}
	}
	if changed < 10 {
		t.Fatalf("only %d inputs carried a git cut; the comparison is measured over too little", changed)
	}
}

// stripGitGlobalOptionsMain4623 is StripGitGlobalOptions as #4623 shipped it
// (main be1b8281), copied verbatim. Reference only.
func stripGitGlobalOptionsMain4623(command string) string {
	if !strings.Contains(command, "git") {
		return ""
	}
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return ""
	}
	type span struct{ start, end int }
	var spans []span
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 3 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			words[i] = WordToString(w)
		}
		stripped, _, _ := stripExecWrappers(words)
		if len(stripped) < 3 {
			return true
		}
		// stripExecWrappers returns a suffix of its input.
		base := len(words) - len(stripped)
		if ProgramName(NormalizeExecName(stripped[0])) != "git" {
			return true
		}
		for i := 1; i < len(stripped); i++ {
			w := stripped[i]
			if !strings.HasPrefix(w, "-") && !strings.HasPrefix(pathnorm.StripShellQuotes(w), "-") {
				break // reached the subcommand
			}
			if !gitValueGlobalOptions[pathnorm.StripShellQuotes(w)] {
				continue // flag-only or --opt=value global
			}
			if i+1 >= len(stripped) {
				break
			}
			from := call.Args[base+i]
			to := call.Args[base+i+1]
			start, end := int(from.Pos().Offset()), int(to.End().Offset())
			if start < 0 || end > len(command) || start >= end {
				break
			}
			spans = append(spans, span{start, end})
			i++ // skip the value word
		}
		return true
	})
	if len(spans) == 0 {
		return ""
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start > spans[j].start })
	out := command
	for _, s := range spans {
		// Cut the option, its value and the whitespace after them.
		end := s.end
		for end < len(out) && (out[end] == ' ' || out[end] == '\t') {
			end++
		}
		out = out[:s.start] + out[end:]
	}
	return out
}
