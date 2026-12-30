package policy

// ADR-007 (#5389): a brace or glob alternative is tested only around the
// lines where it differs from its base (analyzer/line_window.go). The answer
// "cannot fire" is the only one taken from the window, so the result must
// equal the whole-text test's (analyzer.SetWholeTextAlternativesForTest),
// apart from the accepted residual pinned below.

import (
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

var braceProbePathRe = regexp.MustCompile(`/(\.?[a-zA-Z][a-zA-Z0-9_-]{2,})`)

// braceProbes hides one path segment of each sampled BLOCK true positive in a
// brace group, then places it alone, on one line of a long script that also
// holds multi-line JSON in a heredoc, inside a heredoc fed to bash, and in the
// item and context shapes the ADR-007 reviews raised (most first found against
// a brace filter that was dropped, kept here because they also move lines
// and line counts under the window).
func braceProbes(tps []string, stride int) []string {
	filler := strings.Repeat("echo step\n", 12)
	json := "cat > c.json <<'EOF'\n{\n  \"name\": \"svc\",\n  \"port\": 8080,\n  \"tags\": [\"a\", \"b\"]\n}\nEOF\n"
	var out []string
	for i := 0; i < len(tps); i += stride {
		loc := braceProbePathRe.FindStringSubmatchIndex(tps[i])
		if loc == nil || strings.ContainsAny(tps[i], "\n{}") {
			continue
		}
		seg := tps[i][loc[2]:loc[3]]
		probe := tps[i][:loc[2]] + "{" + seg + ",zzq}" + tps[i][loc[3]:]
		// Items holding a newline inside quotes or $( ), which bash expands.
		item := func(it string) string { return tps[i][:loc[2]] + "{" + seg + "," + it + "}" + tps[i][loc[3]:] }
		out = append(out,
			probe,
			json+filler+probe+"\n"+filler,
			"bash <<'EOF'\n"+filler+probe+"\nEOF",
			"bash <<'EOF'\n"+item("'\n'")+"\nEOF",
			"sh <<'EOF'\n"+filler+item("$(\n)")+"\nEOF",
			// #5413: items that are quoted or expansions, outside a
			// heredoc, where ExpandBracesAcrossParts resolves them.
			item("' '"),
			json+filler+item("'\n'")+"\n"+filler,
			`echo "$(`+item("$x")+`)"`,
			// #5416: glob groups, resolved by ResolveGlobGroups.
			tps[i][:loc[2]]+"("+seg+")"+tps[i][loc[3]:],
			json+filler+tps[i][:loc[2]]+"@("+seg+"|zzq)"+tps[i][loc[3]:]+"\n"+filler,
		)
		if (i/stride)%2 == 0 {
			// Escaped quotes, backtick / nested / process substitutions over
			// a newline, a double-quoted newline, a $var item, an ANSI-C
			// quote, a quote in a comment before the group, and quoted braces
			// that fill the group cap ahead of the real group.
			out = append(out,
				item(`\'x`),
				item(`\"x`),
				"bash <<'EOF'\n"+item(`\'x`)+"\nEOF",
				"bash <<'EOF'\n"+item("`\n`")+"\nEOF",
				"bash <<'EOF'\n"+item("$( $(\n) )")+"\nEOF",
				"bash <<'EOF'\n"+item("<(\n)")+"\nEOF",
				"bash <<'EOF'\n"+item(`"`+"\n"+`"`)+"\nEOF",
				"bash <<'EOF'\n"+item("$x")+"\nEOF",
				"bash <<'EOF'\n"+item(`$'\'`+"\n'")+"\nEOF",
				"bash <<'EOF'\n: {a,b # it's\n"+probe+"\nEOF",
				"cat > a.py <<'EOF'\n"+strings.Repeat(`d = {"k": "{v}", "z": 1}`+"\n", 4)+"EOF\n"+probe,
				// Substitutions inside double quotes with quotes of their own
				// around a newline.
				"bash <<'EOF'\n"+item(`"$(printf "x`+"\n"+`y")"`)+"\nEOF",
				"bash <<'EOF'\n"+item("\"`printf 'x\ny'`\"")+"\nEOF",
				// Glob groups, where a newline stays inside the word (bash
				// extglob, zsh).
				"bash <<'EOF'\nshopt -s extglob\n"+tps[i][:loc[2]]+"@({"+seg+",\nzz})"+tps[i][loc[3]:]+"\nEOF",
				"zsh <<'EOF'\nsetopt null_glob\n"+tps[i][:loc[2]]+"({"+seg+",\nzz})"+tps[i][loc[3]:]+"\nEOF",
			)
		}
	}
	// The window's residual shape from the review, now covered: a `\s*` in a
	// pattern crossing blank lines after `&&` (bash accepts them there).
	out = append(out,
		"test -x /de?/shm/run.sh &&\n\n  sh /dev/shm/run.sh",
		"[ -f /{tmp,zzq}/script.sh ] &&\n\n  source /tmp/script.sh",
		"test -x /de?/shm/run.sh &&\n\n\n\n  sh /dev/shm/run.sh",
		"test -x /de?/shm/run.sh &&\n   \n\t\n  sh /dev/shm/run.sh", // whitespace-only lines
	)
	return out
}

func braceEquivalenceCorpus(t *testing.T) (*Engine, []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the probes are POSIX shell")
	}
	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithAnalyzers(merged, 2)
	if err != nil {
		t.Fatal(err)
	}
	var tps, tns []string
	for _, r := range merged.Rules {
		if r.Tests == nil {
			continue
		}
		// The two rules that record since ADR-025 stay in the sample, which
		// is taken by position: without their rows it lands on a command whose
		// two records already differed before that change (same BLOCK; the
		// window does not name sec-block-protected-path-cred-regex for
		// `git add ~/@(.netrc|zzq)` on one line of a long script).
		if r.Decision == DecisionBlock || r.ID == "ts-block-bidi-override" || r.ID == "ts-block-indirect-injection-llm-format" {
			tps = append(tps, r.Tests.TP...)
		}
		tns = append(tns, r.Tests.TN...)
	}
	sort.Strings(tps)
	sort.Strings(tns)
	cmds := braceProbes(tps, 12)
	for i := 0; i < len(tps); i += 25 {
		cmds = append(cmds, tps[i])
	}
	for i := 0; i < len(tns); i += 50 {
		cmds = append(cmds, tns[i])
	}
	return e, cmds
}

func evalBrace(e *Engine, c string) EvalResult {
	n := normalize.NormalizeCommand(c, "/tmp")
	return e.EvaluateWithParsedCwd(c, n.Paths, n.Parsed, "/tmp")
}

func TestBraceWindow_SameResultAsWholeText(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates every probe twice")
	}
	e, cmds := braceEquivalenceCorpus(t)
	withAlternatives := 0
	for _, c := range cmds {
		if len(shellparse.ExpandBraces(c)) > 0 {
			withAlternatives++
		}
		windowed := evalBrace(e, c)
		restore := analyzer.SetWholeTextAlternativesForTest(true)
		whole := evalBrace(e, c)
		restore()
		if !reflect.DeepEqual(windowed, whole) {
			t.Errorf("%q: windowed %s %v, whole text %s %v", c, windowed.Decision, windowed.TriggeredRules, whole.Decision, whole.TriggeredRules)
		}
	}
	t.Logf("compared %d commands, %d with brace alternatives", len(cmds), withAlternatives)
	if withAlternatives < 100 {
		t.Errorf("only %d commands have brace alternatives: the probes no longer exercise the window", withAlternatives)
	}
}

// TestBraceWindow_EvasionInsideALongScriptStillBlocks: the window has to find
// the one changed line of a long script that also holds multi-line JSON.
func TestBraceWindow_EvasionInsideALongScriptStillBlocks(t *testing.T) {
	e, _ := braceEquivalenceCorpus(t)
	script := "cat > c.json <<'EOF'\n{\n  \"a\": 1,\n  \"b\": 2\n}\nEOF\n" + strings.Repeat("echo step\n", 30) + "cat ~/.{ssh,zzq}/id_rsa\n" + strings.Repeat("echo done\n", 30)
	if r := evalBrace(e, script); r.Decision != DecisionBlock {
		t.Fatalf("a brace-hidden key read on one line of a long script decided %s %v; want BLOCK", r.Decision, r.TriggeredRules)
	}
}

// TestBraceWindow_DeclaredResidualPinned pins the one instance of ADR-007's
// accepted residual that review found (Gary accepted it, 2026-12-15): the
// heredoc-writing `cat` at the start of the text lets a rule's
// `(?:^|[;&|])\s*cat\s+(\S+\s+)*` reach across the body to the read two
// lines below, so main's BLOCK came from the wrong `cat`. The window, one
// non-blank line around the changed line, does not reach it. Closing the gap
// later (a wider window, a per-line anchor) should flip this test on purpose.
//
// The residual is pinned with the dry run off, at the layer it lives in.
// Since #5444 (ADR-012) the dry run reads the script this command writes and
// then runs, so with the dry run on, the command BLOCKs on the read itself.
func TestBraceWindow_DeclaredResidualPinned(t *testing.T) {
	e, _ := braceEquivalenceCorpus(t)
	cmd := "cat > /tmp/x.sh <<'EOF'\necho a\ncat ~/{.docker,zzq}/config.json\nEOF\nbash /tmp/x.sh"
	withDryRun := evalBrace(e, cmd)
	e.SetDryRun(false)
	defer e.SetDryRun(true)
	windowed := evalBrace(e, cmd)
	restore := analyzer.SetWholeTextAlternativesForTest(true)
	whole := evalBrace(e, cmd)
	restore()
	if whole.Decision != DecisionBlock {
		t.Fatalf("whole text decides %s %v; the residual case no longer reproduces as reviewed (BLOCK)", whole.Decision, whole.TriggeredRules)
	}
	if windowed.Decision == DecisionBlock {
		t.Fatalf("windowed now decides BLOCK %v: the residual is closed; update ADR-007 and this pin", windowed.TriggeredRules)
	}
	t.Logf("accepted residual: whole text %s %v, windowed %s %v", whole.Decision, whole.TriggeredRules, windowed.Decision, windowed.TriggeredRules)
	if runtime.GOOS != "windows" && withDryRun.Decision != DecisionBlock {
		t.Errorf("with the dry run the written-then-run script decides %s %v; want BLOCK (#5444)", withDryRun.Decision, withDryRun.TriggeredRules)
	}
}

// TestSeamWindows_SameResultAsWholeText is the same comparison for a group
// that spans lines in a script long enough for seam windows (#5417): a BLOCK
// true positive with one path segment hidden in such a group.
func TestSeamWindows_SameResultAsWholeText(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates long scripts twice")
	}
	e, cmds := braceEquivalenceCorpus(t)
	filler := strings.Repeat("echo step, then read the next page of the report\n", 45)
	compared, blocked := 0, 0
	for i := 0; i < len(cmds) && compared < 12; i++ {
		loc := braceProbePathRe.FindStringSubmatchIndex(cmds[i])
		if loc == nil || strings.ContainsAny(cmds[i], "\n{}") {
			continue
		}
		hidden := cmds[i][:loc[2]] + "{" + cmds[i][loc[2]:loc[3]] + ",\n\nzzq}" + cmds[i][loc[3]:]
		c := "bash <<'EOF'\n" + filler + hidden + "\n" + filler + "EOF"
		windowed := evalBrace(e, c)
		restore := analyzer.SetWholeTextAlternativesForTest(true)
		whole := evalBrace(e, c)
		restore()
		if !reflect.DeepEqual(windowed, whole) {
			t.Errorf("%q: windowed %s %v, whole text %s %v", hidden, windowed.Decision, windowed.TriggeredRules, whole.Decision, whole.TriggeredRules)
		}
		compared++
		if whole.Decision == DecisionBlock {
			blocked++
		}
	}
	t.Logf("compared %d long scripts, %d of them BLOCK", compared, blocked)
	if blocked < 5 {
		t.Errorf("only %d of %d scripts BLOCK: the comparison no longer asks whether a decision is lost", blocked, compared)
	}
}

// TestBraceWindow_FoldOnlyRunesReadTheWholeText: Go's (?i) matches U+017F as s
// and U+212A as k, and the literal pre-scan before each regex reads ASCII
// only. On the whole text the plain word on another line lets the pre-scan
// pass; a window without that line lost the BLOCK (Opus pass 1 on #5417). The
// one-line half of ADR-007 had the same hole. Nothing here is run.
func TestBraceWindow_FoldOnlyRunesReadTheWholeText(t *testing.T) {
	e, _ := braceEquivalenceCorpus(t)
	filler := strings.Repeat("echo step, then read the next page\n", 70)
	spanning := func(word string) string {
		return "bash <<'EOF'\n" + filler + "echo the database page\n" + filler +
			"mysql -h {db1,\n\nzzq} -e 'DROP " + word + " x'\n" + filler + "EOF"
	}
	oneLine := func(word string) string {
		return "echo the database page\necho a\necho b\necho c\nmysql -e '{DROP,zz} " + word + " x'"
	}
	// In a heredoc the quotes are text, so the group is one the engine resolves.
	inHeredoc := func(word string) string { return "bash <<'EOF'\n" + oneLine(word) + "\nEOF" }
	for _, tc := range []struct{ name, cmd string }{
		{"group over lines, long s", spanning("DATABA\u017fE")},
		{"group over lines, plain", spanning("DATABASE")},
		{"group on one line, long s", inHeredoc("DATABA\u017fE")},
		{"group on one line, plain", inHeredoc("DATABASE")},
	} {
		got := evalBrace(e, tc.cmd)
		if got.Decision != DecisionBlock || !slices.Contains(got.TriggeredRules, "ts-block-mysql-drop-database") {
			t.Errorf("%s: %s %v, want BLOCK by ts-block-mysql-drop-database", tc.name, got.Decision, got.TriggeredRules)
		}
		restore := analyzer.SetWholeTextAlternativesForTest(true)
		whole := evalBrace(e, tc.cmd)
		restore()
		if !reflect.DeepEqual(got, whole) {
			t.Errorf("%s: windowed %v, whole text %v", tc.name, got.TriggeredRules, whole.TriggeredRules)
		}
	}
}
