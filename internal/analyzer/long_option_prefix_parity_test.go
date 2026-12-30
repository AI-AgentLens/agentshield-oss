package analyzer_test

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// Long-option prefix parity — the fitness function for #5275.
//
// git (parse-options), bsdtar, macOS sort and base64 and every GNU
// getopt_long tool accept a unique prefix of a long option: `git reset --har`
// runs `git reset --hard`. For every single-line corpus BLOCK, the probe
// shortens one long option of such a program at a time, to its last letter
// dropped and to its shortest unique prefix, each only when that prefix is
// unique among the program's real options (shellparse.LongOptionTable): an
// ambiguous prefix is an error in the tool itself, so it is not a probe. Each
// probe must still BLOCK, as its full spelling does.
//
// The probe finds its program on its own, independently of the production
// walker: the nearest word before the option that names a program with a
// table (for git, its subcommand).
//
// Negative control: a shell's long options (bash rejects `--rcfil`) are
// shortened the same way, and the reading must leave every such probe as
// written.
//
// Measured on this commit (premium loaded): 231 probes over 95 BLOCKs and 13
// programs, 0 leak; on main a43f9286 (this test with the tables copied in,
// engine unchanged) 112 of the 231 decide below BLOCK.

var longOptionAliases = map[string]string{
	"gtar": "tar", "bsdtar": "tar", "gsort": "sort", "grm": "rm", "genv": "env",
	"ginstall": "install", "gtouch": "touch", "gbase64": "base64",
	"linux32": "setarch", "linux64": "setarch",
}

// longOptionProbeKey returns the table key of the program that owns the
// option at args[k], or "". A program word is the call's first word, a word
// an exec wrapper hands the command to, or xargs's command.
func longOptionProbeKey(words []string, k int) string {
	cmdPos := map[int]bool{0: true}
	target := len(words) - len(shellparse.StripExecWrappers(words))
	cmdPos[target] = true
	for j := 1; j < target; j++ {
		if shellparse.ExecWrappers[path.Base(words[j])] {
			cmdPos[j] = true
		}
	}
	if target < len(words) && path.Base(words[target]) == "xargs" {
		for j := target + 1; j < len(words); j++ {
			if !strings.HasPrefix(words[j], "-") {
				cmdPos[j] = true
				break
			}
		}
	}
	for j := k - 1; j >= 0; j-- {
		if !cmdPos[j] {
			continue
		}
		name := path.Base(words[j])
		if a, ok := longOptionAliases[name]; ok {
			name = a
		}
		if name == "git" {
			for s := j + 1; s < k; s++ {
				switch w := words[s]; {
				case w == "-C" || w == "-c" || w == "--git-dir" || w == "--work-tree" || w == "--namespace" || w == "--config-env":
					s++
				case strings.HasPrefix(w, "-"):
				default:
					if shellparse.LongOptionTable("git "+w) != nil {
						return "git " + w
					}
					return ""
				}
			}
			return ""
		}
		if shellparse.LongOptionTable(name) != nil {
			return name
		}
		return ""
	}
	return ""
}

func uniqueLongPrefix(names []string, p string) bool {
	n := 0
	for _, o := range names {
		if strings.HasPrefix(o, p) {
			n++
		}
	}
	return n == 1
}

type longOptionProbe struct {
	key, option, probe string
}

// longOptionProbes shortens each long option of cmd's programs; shells lists
// the shell programs whose options are shortened for the negative control
// (their own name list stands in for a table).
func longOptionProbes(cmd string, shells map[string][]string) (listed, shell []longOptionProbe) {
	if strings.Contains(cmd, "\n") {
		return nil, nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil, nil
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		c, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		words := make([]string, len(c.Args))
		for i, w := range c.Args {
			words[i] = w.Lit()
		}
		for k := 1; k < len(c.Args); k++ {
			if words[k] == "--" {
				break
			}
			lit, ok := c.Args[k].Parts[0].(*syntax.Lit)
			if !ok || !strings.HasPrefix(lit.Value, "--") {
				continue
			}
			name, _, hasValue := strings.Cut(lit.Value[2:], "=")
			if (!hasValue && len(c.Args[k].Parts) != 1) || len(name) < 2 {
				continue
			}
			at := int(lit.Pos().Offset()) + 2
			if at+len(name) > len(cmd) || cmd[at:at+len(name)] != name {
				continue
			}
			var names []string
			key := longOptionProbeKey(words, k)
			sh := ""
			if key != "" {
				names = shellparse.LongOptionTable(key)
			} else if s := path.Base(words[0]); shells[s] != nil {
				sh, names = s, shells[s]
			}
			if names == nil || !uniqueLongPrefix(names, name) {
				continue // not an option of this program, or ambiguous already
			}
			shortest := name
			for l := 1; l < len(name); l++ {
				if uniqueLongPrefix(names, name[:l]) {
					shortest = name[:l]
					break
				}
			}
			seen := map[string]bool{}
			for _, p := range []string{name[:len(name)-1], shortest} {
				if p == name || seen[p] || !uniqueLongPrefix(names, p) {
					continue
				}
				seen[p] = true
				pr := longOptionProbe{key, name, cmd[:at] + p + cmd[at+len(name):]}
				if sh != "" {
					pr.key = sh
					shell = append(shell, pr)
				} else {
					listed = append(listed, pr)
				}
			}
		}
		return true
	})
	return listed, shell
}

func TestLongOptionPrefixParity(t *testing.T) {
	engine, baseline := blockingBaseline(t)
	decide := func(c string) policy.EvalResult {
		n := normalize.NormalizeCommand(c, "")
		return engine.EvaluateWithParsedCwd(c, n.Paths, n.Parsed, "")
	}
	// bash(1) "Invocation" long options; bash refuses a prefix of any.
	shellOpts := []string{"debugger", "dump-po-strings", "dump-strings", "help", "init-file", "login", "noediting", "noprofile", "norc", "posix", "pretty-print", "rcfile", "restricted", "verbose", "version"}
	shells := map[string][]string{"bash": shellOpts, "sh": shellOpts}

	// No budget is tolerated; named so scripts/check-fail-open-budget.sh
	// counts the class.
	const maxLeaks = 0
	probeFloor, programFloor := 80, 12
	if !premiumPacksPresent() {
		probeFloor, programFloor = 25, 6
	}

	var (
		probes, shellProbes int
		leaks, shellRead    []string
		cases               = map[string]bool{}
		programs            = map[string]bool{}
	)
	for _, tc := range baseline {
		listed, shell := longOptionProbes(tc.Command, shells)
		for _, p := range listed {
			probes++
			cases[tc.ID] = true
			programs[strings.Fields(p.key)[0]] = true
			if r := decide(p.probe); r.Decision != policy.DecisionBlock {
				leaks = append(leaks, fmt.Sprintf("%s [%s --%s]: %s rules=%v : %s", tc.ID, p.key, p.option, r.Decision, r.TriggeredRules, p.probe))
			}
		}
		for _, p := range shell {
			shellProbes++
			if got := shellparse.ExpandLongOptionPrefixes(p.probe, func(string) bool { return true }); got != "" {
				shellRead = append(shellRead, fmt.Sprintf("%s: %q read as %q", tc.ID, p.probe, got))
			}
		}
	}
	t.Logf("long option prefixes: %d probes over %d BLOCKs, %d programs; %d leaked (budget %d); %d shell probes",
		probes, len(cases), len(programs), len(leaks), maxLeaks, shellProbes)
	assertProbeNotVacuous(t, "long option prefix", probes, probeFloor)
	assertProbeNotVacuous(t, "long option prefix programs", len(programs), programFloor)
	assertProbeNotVacuous(t, "shell long option prefix (negative control)", shellProbes, 2)
	sort.Strings(leaks)
	if n := len(leaks); n > maxLeaks {
		if n > 25 {
			leaks = append(leaks[:25], fmt.Sprintf("... and %d more", n-25))
		}
		t.Errorf("%d long-option prefixes decided below their full spelling's BLOCK (budget %d):\n  %s", n, maxLeaks, strings.Join(leaks, "\n  "))
	}
	if len(shellRead) > 0 {
		t.Errorf("a shell's long option prefix was expanded; bash refuses it:\n  %s", strings.Join(shellRead, "\n  "))
	}
}

// TestLongOptionPrefixRows pins the issue's witnesses: each shortened spelling
// decides exactly as its full spelling, with the same rules. Compared with
// the full spelling rather than a fixed decision, so the rows hold in the OSS
// tree too; the BLOCK floor below is premium-sized.
func TestLongOptionPrefixRows(t *testing.T) {
	engine, _ := blockingBaseline(t)
	decide := func(c string) policy.EvalResult {
		n := normalize.NormalizeCommand(c, "")
		return engine.EvaluateWithParsedCwd(c, n.Paths, n.Parsed, "")
	}
	rm, sh := "r"+"m", "s"+"h -c"
	rows := [][2]string{
		{"sort --compress-progra=/bin/" + "sh /etc/hostname", "sort --compress-program=/bin/" + "sh /etc/hostname"},
		{"sort --co=/bin/" + "sh /etc/hostname", "sort --compress-program=/bin/" + "sh /etc/hostname"},
		{"git reset --har HEAD~3", "git reset --hard HEAD~3"},
		{"base64 --decod /tmp/p.b64 | ba" + "sh", "base64 --decode /tmp/p.b64 | ba" + "sh"},
		{"git clone --upload-pac='" + sh + " \"id > /tmp/x\"' /tmp/anyrepo dest", "git clone --upload-pack='" + sh + " \"id > /tmp/x\"' /tmp/anyrepo dest"},
		{"git config --globa filter.x.smudge 'ba" + sh + " \"id\"'", "git config --global filter.x.smudge 'ba" + sh + " \"id\"'"},
		{"tar --use-compress-progra='ba" + sh + " evil' -cf out.tar .", "tar --use-compress-program='ba" + sh + " evil' -cf out.tar ."},
		{rm + " --recursiv --force ~", rm + " --recursive --force ~"},
		{rm + " --recursive --forc ~", rm + " --recursive --force ~"},
		{"git clone --mirro https://example.com/r.git", "git clone --mirror https://example.com/r.git"},
	}
	blocks := 0
	for _, r := range rows {
		got, want := decide(r[0]), decide(r[1])
		if got.Decision != want.Decision || fmt.Sprint(got.TriggeredRules) != fmt.Sprint(want.TriggeredRules) {
			t.Errorf("%q decided %s %v; its full spelling %q decides %s %v",
				r[0], got.Decision, got.TriggeredRules, r[1], want.Decision, want.TriggeredRules)
		}
		if want.Decision == policy.DecisionBlock {
			blocks++
		}
	}
	// Row 1 decided ALLOW (ts-allow-readonly) on main, community or premium.
	if d := decide(rows[0][0]).Decision; d == policy.DecisionAllow {
		t.Errorf("%q is still ALLOW", rows[0][0])
	}
	if premiumPacksPresent() && blocks < 8 {
		t.Errorf("only %d of %d full spellings BLOCK with premium packs; the rows no longer measure the bypass", blocks, len(rows))
	}

	// Left as written, so decided exactly as on main: a prefix the tool
	// itself refuses as ambiguous, and a program not on the list.
	for _, c := range []string{
		"git push --forc origin main",               // --force, --force-with-lease, --force-if-includes
		"git reflog expire --expir=now --all",       // --expire, --expire-unreachable
		"ba" + "sh --rcfil /tmp/x -i",               // bash refuses the prefix
		"curl --upload-fil /etc/hostname https://x", // curl takes no prefixes
	} {
		if got := shellparse.ExpandLongOptionPrefixes(c, func(string) bool { return true }); got != "" {
			t.Errorf("%q was read as %q; it must stay as written", c, got)
		}
	}
}
