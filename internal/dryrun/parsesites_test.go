package dryrun

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// The parse-site invariant (#5364 Opus pass 1). Every text the interpreter
// parses is either the printed form of a session.parse result (vetted,
// serialized, instrumented) or the run stops before the interpreter parses
// it. A text that skipped session.parse could hold a pipeline, whose left
// stage interp runs on a goroutine of its own, where a panic inside interp
// (crashers_test.go) ends the process.
//
// mvdanSites is every place mvdan.cc/sh parses shell text at run time, and
// every goroutine it starts, in the packages the dry run runs (interp,
// expand, internal, pattern, fileutil; syntax is the parser itself), each
// with how the dry run handles it. TestParseSites_TableMatchesTheModule
// re-derives the list from the module source and fails on any difference,
// so a mvdan.cc/sh upgrade forces a re-audit of this table. The site is the
// file, line and trimmed source line at the pinned version.
const mvdanVersion = "v3.14.1"

var mvdanSites = []struct{ site, handled string }{
	// Parse sites.
	{`interp/builtin.go:462: file, err := p.Parse(strings.NewReader(src), "")`,
		"eval: session.call resolves the call as interp does (runsBuiltin: builtin NAME, command [-v] [--] NAME) and hands eval the printed vetInterpreted form of strings.Join(args, \" \") in place of its arguments; any failure stops the run"},
	{`interp/builtin.go:486: file, err := p.Parse(f, path)`,
		"source/.: session.call counts a pending source on every source call, whatever the path; the next read the open handler serves is openSourced: the path's text through vetInterpreted, printed, or no file and a stopped run"},
	{`interp/builtin.go:907: for w, err := range parser.WordsSeq(strings.NewReader(src)) {`,
		"alias NAME=VALUE: session.call stops the run on any alias definition (an alias body is parsed here and expanded at use, past vet)"},
	{`interp/handler.go:231: file, err := syntax.NewParser().Parse(bytes.NewReader(b), args[0])`,
		"DefaultExecHandler's script reading: unreachable, the exec handler never calls the next handler (TestRun_TouchesNothing)"},
	{`interp/runner.go:233: str, err := expand.Document(r.ecfg, word)`,
		"not a parse: expands a here-document word that is already in the AST"},
	{`interp/runner.go:856: file, err := p.Parse(strings.NewReader(callback), name+" trap")`,
		"trap callback: session.call finds the callback as interp's trap does (trapCallback, mvdanFlags) and replaces it with its printed vetInterpreted form; any failure stops the run"},
	{`interp/vars.go:365: expr, err := syntax.NewParser().Arithmetic(strings.NewReader(sub))`,
		"unset NAME[SUB]: crashes() stops the run on any unset argument whose subscript is not empty, @, *, a decimal integer or a name"},
	// Goroutines.
	{`interp/runner.go:117: go func() {`,
		"process substitution: vet refuses it before anything runs"},
	{`interp/runner.go:324: go func() {`,
		"a background job (and coproc, which vet refuses): serialize rewrites every `x &` to `( x )` in every text session.parse makes"},
	{`interp/runner.go:516: wg.Go(func() {`,
		"a pipeline's left stage: serialize rewrites every `a | b` to `( a ) > P; ( b ) < P` in every text session.parse makes"},
	{`interp/runner.go:958: go func() {`,
		"a here-document's writer: io.WriteString of an expanded string to a pipe, no script code"},
	{`interp/runner.go:1069: go func() {`,
		"a here-string's writer: io.WriteString to a pipe, no script code"},
	{`interp/stdin_os.go:40: go func() {`,
		"stdin copy for a non-file stdin: io.Copy to a pipe, no script code"},
	{`interp/builtin.go:1074: stop := context.AfterFunc(ctx, func() {`,
		"read's cancellation: sets a read deadline on stdin and closes a channel, no script code"},
}

var (
	parseCall = regexp.MustCompile(`\.(Parse|Arithmetic|WordsSeq|Words|Document|Interactive|InteractiveSeq|Stmts|StmtsSeq)\(`)
	goStart   = regexp.MustCompile(`(^|[^A-Za-z_])go (func|[A-Za-z_][A-Za-z_0-9.]*)\(|\.Go\(|AfterFunc\(`)
)

func TestParseSites_TableMatchesTheModule(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}} {{.Version}}", "mvdan.cc/sh/v3").Output()
	if err != nil {
		t.Fatalf("go list -m mvdan.cc/sh/v3: %v", err)
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		t.Fatalf("go list -m: %q", out)
	}
	dir, version := f[0], f[1]
	if version != mvdanVersion {
		t.Errorf("mvdan.cc/sh is %s, the table is %s's: re-audit every site (parse calls and goroutines) and repin", version, mvdanVersion)
	}
	var found []string
	for _, pkg := range []string{"interp", "expand", "internal", "pattern", "fileutil"} {
		files, _ := filepath.Glob(filepath.Join(dir, pkg, "*.go"))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			fh, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(fh)
			for n := 1; sc.Scan(); n++ {
				line := strings.TrimSpace(sc.Text())
				if strings.HasPrefix(line, "//") {
					continue
				}
				if parseCall.MatchString(line) || goStart.MatchString(line) {
					found = append(found, pkg+"/"+filepath.Base(file)+":"+strconv.Itoa(n)+": "+line)
				}
			}
			fh.Close()
		}
	}
	var want []string
	for _, s := range mvdanSites {
		want = append(want, s.site)
	}
	slices.Sort(found)
	slices.Sort(want)
	for _, s := range found {
		if !slices.Contains(want, s) {
			t.Errorf("new parse site or goroutine in mvdan.cc/sh, not in mvdanSites: %s\n\tdecide how the dry run handles it, then add it", s)
		}
	}
	for _, s := range want {
		if !slices.Contains(found, s) {
			t.Errorf("mvdanSites names a site the module no longer has: %s", s)
		}
	}
	if len(found) < 10 {
		t.Fatalf("found %d sites: the scan is vacuous", len(found))
	}
}

// runsBuiltin and trapCallback read arguments as interp does: a
// differential against the interpreter itself. A bare interpreter runs each
// argument list; its CallHandler records whether the marker command ran
// (eval) or which callback trap stored (printed by `trap`).
func TestMvdanFlagsParity(t *testing.T) {
	ran := func(src string) (marked bool, out string) {
		f, err := syntax.NewParser().Parse(strings.NewReader(src), "")
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		r, err := interp.New(interp.StdIO(strings.NewReader(""), &b, &b),
			interp.CallHandler(func(ctx context.Context, args []string) ([]string, error) {
				if args[0] == "zzmark" {
					marked = true
					return []string{"true"}, nil
				}
				return args, nil
			}),
			interp.ExecHandlers(func(next interp.ExecHandlerFunc) interp.ExecHandlerFunc {
				return func(ctx context.Context, args []string) error { return nil }
			}))
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Run(context.Background(), f)
		return marked, b.String()
	}
	for _, args := range [][]string{
		{"eval", "zzmark"},
		{"builtin", "eval", "zzmark"},
		{"builtin", "--", "eval", "zzmark"},
		{"command", "eval", "zzmark"},
		{"command", "--", "eval", "zzmark"},
		{"command", "-v", "eval", "zzmark"},
		{"command", "-p", "eval", "zzmark"},
		{"command", "-vp", "eval", "zzmark"},
		{"command", "-", "eval", "zzmark"},
		{"command", "+v", "eval", "zzmark"},
		{"command", "command", "eval", "zzmark"},
		{"command", "builtin", "eval", "zzmark"},
		{"builtin", "command", "--", "eval", "zzmark"},
		{"command", "--", "--", "eval", "zzmark"},
		{"command", "ls", "eval", "zzmark"},
		{"builtin", "ls", "eval", "zzmark"},
		{"command"},
		{"builtin"},
	} {
		marked, _ := ran(strings.Join(args, " "))
		name, rest := runsBuiltin(args)
		ours := name == "eval" && len(rest) > 0 && rest[0] == "zzmark"
		if marked != ours {
			t.Errorf("%q: interp ran eval: %v; runsBuiltin says %q %q", args, marked, name, rest)
		}
	}
	for _, args := range [][]string{
		{"zzcb", "EXIT"},
		{"--", "zzcb", "EXIT"},
		{"-", "zzcb", "EXIT"},
		{"-", "--", "zzcb", "EXIT"},
		{"--", "-", "zzcb", "EXIT"},
		{"-", "-", "zzcb", "EXIT"},
		{"-l", "zzcb", "EXIT"},
		{"-p", "zzcb", "EXIT"},
		{"-x", "zzcb", "EXIT"},
		{"+", "zzcb", "EXIT"},
		{"zzcb", "ERR", "EXIT"},
		{"zzcb"},
		{"--", "zzcb"},
		{"-", "EXIT"},
	} {
		_, out := ran("trap " + strings.Join(args, " ") + "; trap")
		stored := strings.Contains(out, "trap -- \"zzcb\"")
		i, ok := trapCallback(args)
		ours := ok && args[i] == "zzcb"
		if stored != ours {
			t.Errorf("trap %q: interp stored the callback: %v; trapCallback says %d %v", args, stored, i, ok)
		}
	}
}

// crashPayload is a pipeline whose stage panics inside interp's pattern
// translation, a panic no refusal names (TestRun_AnUnrefusedInterpreterPanicEndsTheRun).
const crashPayload = `{ case x in ["0-*]") ;; esac; } | :`

// parseSiteShapes push crashPayload through every parse site, by every
// spelling interp's dispatch admits (flags, --, builtin and command
// wrappers, zsh's words, a computed command name, a function, nesting),
// and every path a source can resolve.
func parseSiteShapes(p string) map[string]string {
	q := sq(p)
	return map[string]string{
		"eval":                          "eval " + q,
		"eval --":                       "eval -- " + q,
		"builtin eval":                  "builtin eval " + q,
		"command eval":                  "command eval " + q,
		"command -- eval":               "command -- eval " + q,
		"command command -- eval":       "command command -- eval " + q,
		"command builtin eval":          "command builtin eval " + q,
		"builtin command -- eval":       "builtin command -- eval " + q,
		"noglob eval":                   "noglob eval " + q,
		"computed eval":                 "x=eval; $x " + q,
		"eval in a function":            "f() { eval \"$1\"; }; f " + q,
		"eval in eval":                  "eval " + sq("eval "+q),
		"eval in a nested shell":        "bash -c " + sq("eval "+q),
		"trap EXIT":                     "trap " + q + " EXIT",
		"trap -- EXIT":                  "trap -- " + q + " EXIT",
		"trap - EXIT":                   "trap - " + q + " EXIT",
		"trap - -- EXIT":                "trap - -- " + q + " EXIT",
		"trap ERR":                      "trap " + q + " ERR; false",
		"builtin trap --":               "builtin trap -- " + q + " EXIT",
		"command -- trap -":             "command -- trap - " + q + " EXIT",
		"trap in eval":                  "eval " + sq("trap "+q+" EXIT"),
		"source /dev/stdin":             "echo " + q + " | . /dev/stdin",
		"source /dev/stdin here-string": ". /dev/stdin <<< " + q,
		"source ./stdin in /dev":        "cd /dev; echo " + q + " | . ./stdin",
		"source stdin on PATH":          "PATH=/dev; echo " + q + " | source stdin",
		"source /dev/fd/0":              "echo " + q + " | . /dev/fd/0",
		"source /proc/self/fd/0":        "echo " + q + " | source /proc/self/fd/0",
		"builtin source":                "echo " + q + " | builtin source /dev/stdin",
		"command -- .":                  "echo " + q + " | command -- . /dev/stdin",
		"source a guessed pipe file":    "echo " + q + " > " + pipePrefix + "1; . " + pipePrefix + "1",
		"source a file":                 ". /etc/profile",
		"alias":                         "alias zq=" + sq("$( "+p+" )") + "; zq",
		"builtin alias":                 "builtin alias zq=" + sq("$( "+p+" )") + "; zq",
		"command -- alias":              "command -- alias zq=" + sq("$( "+p+" )") + "; zq",
		"unset subscript":               "a=(1 2); unset " + sq("a[$( "+p+" )]"),
		"unset -v subscript":            "a=(1 2); unset -v " + sq("a[$( "+p+" )]"),
		"command -- unset subscript":    "a=(1 2); command -- unset " + sq("a[$( "+p+" )]"),
		"unset subscript in eval":       "a=(1 2); eval " + sq("unset 'a[$( "+p+" )]'"),
	}
}

// TestParseSites_CrashPayloadNeverReachesAnInterpreterGoroutine: through
// every parse site and spelling, crashPayload ends the run (Stop set: a
// refusal, or "panic" on the recovered run goroutine) and the process
// survives. Each runs in a child process: a panic on an interpreter
// goroutine would end this one. Controls: a benign pipeline through each
// shape survives too, and the bare interpreter does crash on the payload in
// a pipeline (so the shapes test something).
func TestParseSites_CrashPayloadNeverReachesAnInterpreterGoroutine(t *testing.T) {
	if os.Getenv("DRYRUN_CHILD") != "" {
		t.Skip("child")
	}
	if !rawPanics(strings.TrimSuffix(crashPayload, " | :")) {
		t.Skip("mvdan.cc/sh no longer panics on the payload; pick another")
	}
	shapes := parseSiteShapes(crashPayload)
	benign := parseSiteShapes("echo hi | :")
	for name, cmd := range shapes {
		out, survived := runChild(t, cmd)
		if !survived {
			t.Errorf("%s: the process died: %s", name, firstPanic(out))
			continue
		}
		if stop := childStop(out); stop == "" {
			// Only a shape whose site never parses the payload may end
			// on its own.
			switch name {
			case "source /dev/fd/0", "source /proc/self/fd/0", "source a guessed pipe file", "source a file":
			default:
				t.Errorf("%s: the run ended on its own; want a refusal or a recovered panic", name)
			}
		}
		if out, survived := runChild(t, benign[name]); !survived {
			t.Errorf("control %s (benign): the process died: %s", name, firstPanic(out))
		}
	}
	t.Logf("%d shapes through %d parse sites", len(shapes), 5)
}

// TestParseSites_ChildRun is the child: it dry-runs DRYRUN_CHILD and prints
// its stop.
func TestParseSites_ChildRun(t *testing.T) {
	cmd := os.Getenv("DRYRUN_CHILD")
	if cmd == "" {
		t.Skip("child only")
	}
	if os.Getenv("DRYRUN_CHILD_NOSERIALIZE") != "" {
		defer setSerializeForTest(false)()
	}
	if h := os.Getenv("DRYRUN_CHILD_PANIC"); h != "" {
		defer SetHandlerHookForTest(func(name string) {
			if name == h {
				panic("handler panic for the test")
			}
		})()
	}
	r := Run(cmd, "/")
	t.Logf("CHILD-SURVIVED stop=%q", r.Stop)
}

func runChild(t *testing.T, cmd string, env ...string) (string, bool) {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestParseSites_ChildRun$", "-test.v")
	c.Env = append(append(os.Environ(), "DRYRUN_CHILD="+cmd), env...)
	b, _ := c.CombinedOutput()
	return string(b), strings.Contains(string(b), "CHILD-SURVIVED")
}

var childStopRE = regexp.MustCompile(`CHILD-SURVIVED stop="([^"]*)"`)

func childStop(out string) string {
	if m := childStopRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

func firstPanic(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "panic") {
			return l
		}
	}
	return "(no panic line)"
}

// TestRun_EachHandlerRecoversItsOwnPanic pins the per-handler recovers,
// which serialize makes a second layer: with serialize switched off (a
// test seam), a pipeline's first stage runs on a goroutine interp starts,
// where only the handler's own recover stands between a panic and the end
// of the process. Child processes; the control runs the same with the hook
// off.
func TestRun_EachHandlerRecoversItsOwnPanic(t *testing.T) {
	if os.Getenv("DRYRUN_CHILD") != "" {
		t.Skip("child")
	}
	for _, c := range []struct{ name, cmd, hook string }{
		{"call handler", "zzpanic | cat", "zzpanic"},
		{"open handler", "{ cat < /zzpanic; } | cat", "open /zzpanic"},
		{"exec handler", "zzprog | cat", "exec zzprog"},
		{"stat handler", "{ cd /zzpanic; } | cat", "stat /zzpanic"},
	} {
		out, survived := runChild(t, c.cmd, "DRYRUN_CHILD_NOSERIALIZE=1", "DRYRUN_CHILD_PANIC="+c.hook)
		if !survived || childStop(out) != "panic" {
			t.Errorf("%s: survived %v, stop %q; want the run to end on its recover: %s", c.name, survived, childStop(out), firstPanic(out))
		}
		if out, survived := runChild(t, c.cmd, "DRYRUN_CHILD_NOSERIALIZE=1"); !survived || childStop(out) != "" {
			t.Errorf("control %s: survived %v, stop %q", c.name, survived, childStop(out))
		}
	}
}

// A text a parse site would parse that does not parse here stops the run
// (vetInterpreted), rather than reaching the interpreter as written.
func TestRun_InterpretedParseErrorStopsTheRun(t *testing.T) {
	for _, cmd := range []string{
		"eval " + sq(`echo "unterminated`),
		"trap " + sq(`echo "unterminated`) + " EXIT",
		"echo " + sq(`echo "unterminated`) + " | . /dev/stdin",
	} {
		if r := Run(cmd, "/"); r.Stop != "parse error in an interpreted text" {
			t.Errorf("%q: stop %q; want a parse-error stop", cmd, r.Stop)
		}
	}
	if r := Run("eval 'echo ok'", "/"); r.Stop != "" {
		t.Errorf("control: stop %q", r.Stop)
	}
}
