package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// `true && { cat; } < K` opens the same file as `true; { cat; } < K`, and it
// decides the same, with the same rules (#5255). A twin is one compound
// command with one redirect, joined to its neighbour by an operator (cmd) or
// by `;` (semi). Paths are assembled at runtime: the hook reads test sources.
type twin5255 struct{ cmd, semi string }

type redirect5255 struct{ inline, tail string }

var kinds5255 = []string{
	"{ echo x; }", "( echo x )", "{ cat; }",
	"while read l; do echo $l; done", "until false; do cat; done",
	"for i in 1 2; do echo $i; done", "for ((i=0;i<2;i++)); do echo $i; done",
	"select x in a b; do echo $x; done",
	"if true; then cat; fi", "if true; then echo a; else echo b; fi",
	"case a in a) cat;; esac", "[[ -n x ]]", "((1))",
}

func redirects5255() []redirect5255 {
	kube, hook := "~/.ku"+"be/config", ".git/ho"+"oks/pre-commit"
	return []redirect5255{
		// Sensitive targets.
		{"< " + kube, ""}, {"3< " + kube, ""}, {"<> " + kube, ""}, {"> " + kube, ""},
		{"> " + hook, ""}, {">> ~/.bash" + "rc", ""}, {"> ~/.claude/set" + "tings.json", ""},
		{"> /dev/s" + "da", ""}, {">> /var/spool/cr" + "on/root", ""}, {"> /etc/pass" + "wd", ""},
		// Ordinary ones.
		{"> out.log", ""}, {">> /tmp/build.log", ""}, {"> /dev/null", ""}, {"> /dev/null 2>&1", ""},
		{"2> err.log", ""}, {"2>/dev/null", ""}, {"&> out.log", ""}, {"> README.md", ""},
		{"> src/main.go", ""}, {"> \"$out\"", ""}, {"< notes.txt", ""}, {"< /dev/null", ""},
		// No named file, or data.
		{"<&3", ""}, {">&2", ""}, {"<<< hello", ""}, {"<<<hello", ""}, {"<<< " + kube, ""}, {"<<<" + kube, ""},
		{"<<EOF", "\nhello\nEOF"}, {"<<EOF", "\n" + kube + "\nEOF"}, {"< <(cat notes.txt)", ""},
	}
}

// contexts5255 are the places the compound command Y stands. OP is the joiner,
// TAIL the heredoc body, which starts on the next line.
var contexts5255 = []string{
	"true OP YTAIL", "Y OP trueTAIL",
	"( true OP YTAIL\n)", "{ true OP YTAIL\n}", "echo $(true OP YTAIL\n)", "f() { true OP YTAIL\n}; f", "bash -c 'true OP YTAIL\n'",
	"true OP ! YTAIL", "true OP time YTAIL", "true OP Y &TAIL",
}

func twins5255(contexts, ops, kinds []string, redirects []redirect5255) []twin5255 {
	var out []twin5255
	for _, c := range contexts {
		for _, op := range ops {
			for _, k := range kinds {
				for _, r := range redirects {
					fill := func(op string) string {
						return strings.NewReplacer("OP", op, "Y", k+" "+r.inline, "TAIL", r.tail).Replace(c)
					}
					out = append(out, twin5255{fill(op), fill(";")})
				}
			}
		}
	}
	return out
}

func twinEngine5255(t *testing.T) (*Engine, string) {
	t.Helper()
	home := t.TempDir()
	testhome.Set(t, home)
	pol, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("../../packs/premium"); err == nil {
		if pol, _, err = LoadPacks("../../packs/premium", pol); err != nil {
			t.Fatal(err)
		}
	}
	e, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	return e, filepath.Join(home, "proj")
}

func each5255(n int, f func(i int)) {
	var wg sync.WaitGroup
	next := make(chan int)
	for range max(1, min(3, runtime.NumCPU())) {
		wg.Go(func() {
			for i := range next {
				f(i)
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

func TestCompoundRedirectDecidesAsItsSemicolonTwin_5255(t *testing.T) {
	e, cwd := twinEngine5255(t)
	ops := []string{"&&", "||", "|", "|&"}
	redirects := redirects5255()
	twins := twins5255(contexts5255[:2], ops, kinds5255, []redirect5255{redirects[0], redirects[4], redirects[10]})
	twins = append(twins, twins5255(contexts5255, ops[:1], kinds5255[:1], redirects)...)
	blocks := make([]bool, len(twins))
	each5255(len(twins), func(i int) {
		w := twins[i]
		got, want := evalAt(e, w.cmd, cwd), evalAt(e, w.semi, cwd)
		blocks[i] = got.Decision == DecisionBlock
		if got.Decision != want.Decision || !slices.Equal(got.TriggeredRules, want.TriggeredRules) {
			t.Errorf("%q: %v %v; its twin %q: %v %v", w.cmd, got.Decision, got.TriggeredRules, w.semi, want.Decision, want.TriggeredRules)
		}
	})
	stopped := 0
	for _, b := range blocks {
		if b {
			stopped++
		}
	}
	if stopped < 100 || stopped > len(twins)-100 {
		t.Errorf("%d of %d twins BLOCK: the table no longer holds both sides", stopped, len(twins))
	}
}

// A redirect with no command opens its file too (zsh prints it), after any
// joiner, and with or without a space after the operator.
func TestRedirectWithNoCommand_5255(t *testing.T) {
	env := newEnv5255(t)
	for _, form := range []string{"%s", "true; %s", "true && %s", "[[ -n x ]] %s", "[[ -n x ]] && [[ -n y ]] %s", "echo $(true; %s)"} {
		for _, r := range []string{"< ~/.acme/key", "<~/.acme/key", ">~/.acme/key"} {
			env.check(t, strings.Replace(form, "%s", r, 1), "proj", DecisionBlock, ProtectedPathRuleID)
		}
		for _, r := range []string{"<notes.txt", ">out.log", "2>/dev/null", "<&3", "<<<text"} {
			cmd := strings.Replace(form, "%s", r, 1)
			for name, e := range env.engines {
				if got := evalAt(e, cmd, filepath.Join(env.home, "proj")); got.Decision != DecisionAudit {
					t.Errorf("%s %q: %v %v; want AUDIT", name, cmd, got.Decision, got.TriggeredRules)
				}
			}
		}
	}
}
