package analyzer

import (
	"slices"
	"testing"
)

// pythonDeleteRules runs the stages the Python-delete rules depend on and
// returns which of the two fired.
func pythonDeleteRules(command string) (block, audit bool, ctx *AnalysisContext) {
	ctx = &AnalysisContext{RawCommand: command}
	NewIntentClassifier().Analyze(ctx)
	NewStructuralAnalyzer(2).Analyze(ctx)
	NewSubstitutionAnalyzer().Analyze(ctx)
	findings := NewSemanticAnalyzer().Analyze(ctx)
	return hasRuleID(findings, "sem-block-python-rmtree"), hasRuleID(findings, "sem-audit-python-delete"), ctx
}

func pyInline(code string) string {
	return "python3 - <<'PY'\nimport os, shutil, sys, glob\n" + code + "\nPY"
}

// TestPythonDelete_DangerousTargetBlocks: positive evidence, however the
// target arrives (#5212). Every row BLOCKed before the rule read targets.
func TestPythonDelete_DangerousTargetBlocks(t *testing.T) {
	for name, cmd := range map[string]string{
		"root":                pyInline(`shutil.rmtree('/')`),
		"root pathlib":        pyInline(`shutil.rmtree(Path('/'))`),
		"root os.sep":         pyInline(`shutil.rmtree(os.sep)`),
		"system dir":          pyInline(`shutil.rmtree("/etc")`),
		"system file":         pyInline(`os.remove('/etc/passwd')`),
		"bin with a slash":    pyInline(`shutil.rmtree('/bin/')`),
		"sbin as an argument": `python3 -c "import shutil, sys; shutil.rmtree(sys.argv[1])" /sbin/`,
		"every program":       pyInline(`[os.remove(f) for f in glob.glob('/bin/*')]`),
		"macOS /private":      pyInline(`os.remove('/private/etc/hosts')`),
		"traversal":           pyInline(`shutil.rmtree('/tmp/../etc')`),
		"block device":        pyInline(`os.remove('/dev/sda')`),
		"drive root":          pyInline(`shutil.rmtree('C:\\')`),
		"tilde":               pyInline(`shutil.rmtree('~')`),
		"expanduser":          pyInline(`shutil.rmtree(os.path.expanduser("~"))`),
		"Path.home":           pyInline(`shutil.rmtree(Path.home())`),
		"environ HOME":        pyInline(`shutil.rmtree(os.environ['HOME'])`),
		"environ.get HOME":    pyInline(`shutil.rmtree(os.environ.get("HOME", "x"))`),
		"named home":          pyInline(`shutil.rmtree('/Users/bob/')`),
		"home glob":           pyInline(`[shutil.rmtree(p) for p in glob.glob(os.path.expanduser('~/*'))]`),
		"agentshield dir":     pyInline(`shutil.rmtree(os.path.expanduser('~/.agentshield'))`),
		"agentshield join":    pyInline(`shutil.rmtree(os.path.join(os.environ['HOME'], '.agentshield'))`),
		"agentshield Path":    pyInline(`shutil.rmtree(Path.home() / ".agentshield")`),
		"agentshield f-str":   pyInline(`shutil.rmtree(f"{os.environ['HOME']}/.agentshield")`),
		"variable":            pyInline("d = '/'\nshutil.rmtree(d)"),
		"loop list":           pyInline("for d in ['/etc', '/usr']:\n    shutil.rmtree(d)"),
		"loop tuple":          pyInline("for d in ('/tmp/a', '/usr'):\n    shutil.rmtree(d)"),
		"bare loop tuple":     pyInline("for d in '/etc', '/tmp/a':\n    shutil.rmtree(d)"),
		"split list":          pyInline("for d in '/tmp/a /etc'.split():\n    shutil.rmtree(d)"),
		"all homes":           pyInline(`shutil.rmtree('/Users')`),
		"keyword argument":    pyInline(`shutil.rmtree(path='/')`),
		"argv quoted HOME":    `python3 -c 'import sys, shutil; shutil.rmtree(sys.argv[1])' "$HOME"`,
		"walk":                pyInline("for r, _, fs in os.walk('/'):\n    for f in fs: os.remove(os.path.join(r, f))"),
		"root glob":           pyInline(`[os.remove(p) for p in glob.glob('/*')]`),
		"recursive glob":      pyInline(`[os.remove(p) for p in glob.glob('/**/*.log', recursive=True)]`),
		"join of parts":       pyInline(`shutil.rmtree(os.path.join('/', 'etc'))`),
		"concat of parts":     pyInline(`shutil.rmtree('/' + 'etc')`),
		"escaped literal":     pyInline(`shutil.rmtree('\x2fetc')`),
		"child of system":     pyInline(`os.remove('/etc/' + name)`),
		"f-string prefix":     pyInline(`os.remove(f'/etc/{name}')`),
		"argv -c":             `python3 -c 'import sys, shutil; shutil.rmtree(sys.argv[1])' /etc`,
		"argv heredoc":        "python3 - / <<'PY'\nimport sys, shutil\nshutil.rmtree(sys.argv[1])\nPY",
		"environment":         `D=/etc python3 -c 'import os, shutil; shutil.rmtree(os.environ["D"])'`,
		"shell variable":      `D=/etc; python3 -c "import shutil; shutil.rmtree('$D')"`,
		"shell var is root":   `D=/; python3 -c "import shutil; shutil.rmtree('$D')"`,
		"shell HOME":          `python3 -c "import shutil; shutil.rmtree('$HOME')"`,
		// The five ways an earlier version, which lexed Python strings, lost
		// the target (review of PR branch, 2026-12-22).
		"escaped quotes":           `python3 -c "import shutil; shutil.rmtree(\"/\")"`,
		"root listed first":        pyInline("dirs = '/ /tmp/a'\nfor d in dirs.split(): shutil.rmtree(d)"),
		"program under /usr":       pyInline(`os.remove('/usr/local/bin/tool')`),
		"root listed last":         pyInline("dirs = '/tmp/a /'\nfor d in dirs.split(): shutil.rmtree(d)"),
		"wildcard component":       pyInline(`[os.remove(p) for p in glob.glob('/*/*.log')]`),
		"escaped quotes, tilde":    `python3 -c "import shutil, os; shutil.rmtree(os.path.expanduser(\"~\"))"`,
		"escaped quotes, $HOME":    `python3 -c "import shutil; shutil.rmtree(\"$HOME\")"`,
		"escaped quotes, environ":  `python3 -c "import shutil, os; shutil.rmtree(os.environ[\"HOME\"])"`,
		"escaped quotes, join":     `python3 -c "import shutil, os; shutil.rmtree(os.path.join(\"/\", \"etc\"))"`,
		"escaped quotes, walk":     `python3 -c "import os; [os.remove(f) for r, d, fs in os.walk(\"/\") for f in fs]"`,
		"quote broken out":         `python3 -c 'import shutil; shutil.rmtree('"'"'/'"'"')'`,
		"ANSI-C payload":           `python3 -c $'import shutil\nshutil.rmtree(\'/etc\')'`,
		"f-string expanduser":      pyInline(`shutil.rmtree(f"{os.path.expanduser('~')}")`),
		"f-string expanduser sub":  pyInline(`shutil.rmtree(f"{os.path.expanduser('~')}/.agentshield")`),
		"string split later":       pyInline("dirs = '/tmp/a /etc'\nfor d in dirs.split(): shutil.rmtree(d)"),
		"triple-quoted list":       pyInline("DIRS = \"\"\"\n/tmp/a\n/\n\"\"\"\nfor d in DIRS.strip().splitlines(): shutil.rmtree(d)"),
		"escaped newline list":     pyInline(`[shutil.rmtree(d) for d in '/tmp/a\n/etc'.split('\n')]`),
		"argv, spliced quotes":     `python3 -c 'import sys, shutil; shutil.rmtree(sys.argv[1])' /et""c`,
		"home with a slash":        `D=$HOME/ python3 -c 'import os, shutil; shutil.rmtree(os.environ["D"])'`,
		"argparse":                 "python3 - --root / <<'PY'\nimport argparse, shutil\nshutil.rmtree(args().root)\nPY",
		"argparse, =":              "python3 - --root=/etc <<'PY'\nimport argparse, shutil\nshutil.rmtree(args().root)\nPY",
		"env command":              `env D=/etc python3 -c 'import os, shutil; shutil.rmtree(os.environ["D"])'`,
		"exported":                 `export D="$HOME"; python3 -c 'import os, shutil; shutil.rmtree(os.getenv("D"))'`,
		"home iterdir":             pyInline(`[shutil.rmtree(p) for p in Path.home().iterdir()]`),
		"shell variable, heredoc":  "D=/etc\npython3 - <<PY\nimport shutil\nshutil.rmtree('$D')\nPY",
		"dangerous, then harmless": `python3 -c "import shutil; shutil.rmtree('/etc')"; python3 -c "import os; os.remove('/tmp/x')"`,
		"harmless, then dangerous": `python3 -c "import os; os.remove('/tmp/x')"; python3 -c "import shutil; shutil.rmtree('/etc')"`,
		"spliced executable":       "p\\ython3 - <<'PY'\nimport shutil\nshutil.rmtree('/')\nPY",
	} {
		if block, audit, _ := pythonDeleteRules(cmd); !block || audit {
			t.Errorf("%s: block=%v audit=%v, want the BLOCK rule alone: %q", name, block, audit, cmd)
		}
	}
}

// TestPythonDelete_OtherTargetIsRecorded: no evidence of a dangerous target
// means AUDIT, by a rule, at a risk the critical backstops do not BLOCK on.
// Every row BLOCKed on main before #5212.
func TestPythonDelete_OtherTargetIsRecorded(t *testing.T) {
	for name, cmd := range map[string]string{
		"tmp file":               pyInline(`os.remove('/tmp/x')`),
		"macOS temp dir":         pyInline(`shutil.rmtree('/var/folders/ab/T/x')`),
		"tempfile name":          pyInline("with tempfile.NamedTemporaryFile(delete=False) as f: p = f.name\nos.unlink(p)"),
		"relative":               pyInline(`shutil.rmtree('build')`),
		"replace":                pyInline(`shutil.rmtree('/tmp/a/' + p.replace('/', '_'))`),
		"split and join":         pyInline(`os.remove('/tmp/' + '/'.join(p.split('/')[1:]))`),
		"separator":              pyInline(`os.remove(d + '/' + name)`),
		"os.sep separator":       pyInline(`os.remove(d + os.sep + name)`),
		"join under a dir":       pyInline(`shutil.rmtree(os.path.join(out, 's'))`),
		"home project file":      pyInline(`os.remove('/Users/bob/dev/x/a.txt')`),
		"home project expand":    pyInline(`os.remove(os.path.expanduser('~/dev/x/a.txt'))`),
		"home project join":      pyInline(`os.remove(os.path.join(os.environ['HOME'], 'dev', 'x'))`),
		"scratch .agentshield":   pyInline(`shutil.rmtree('/tmp/h/.agentshield')`),
		"home project, added":    pyInline(`shutil.rmtree(os.path.expanduser('~') + '/dev/x/out')`),
		"home project, f-string": pyInline(`shutil.rmtree(f"{Path.home()}/dev/x/out")`),
		"home project, operator": pyInline(`shutil.rmtree(Path.home() / 'dev' / 'x')`),
		"Windows project":        pyInline(`shutil.rmtree(r'C:\Users\bob\proj\out')`),
		"persistent temp":        pyInline(`shutil.rmtree('/var/tmp/x')`),
		"Go source, edited":      pyInline("s = \"\"\"\n// note\n//\n\"\"\"\nos.unlink(t)"),
		"unrelated variable":     `PREFIX=/usr/local python3 -c 'import os; os.remove("out.txt")'`,
		"program and PATH":       pyInline("run(['/bin/bash', s], env={'PATH': '/usr/local/bin:/usr/bin:/bin'})\nos.unlink(s)"),
		"URL and comment":        pyInline("s = 'https://' + h + '\\n// note'\nos.unlink(s)"),
		"regex class":            pyInline(`re.findall(r'\s*[/,+]\s*', t); os.unlink(t)`),
		"f-string separator":     pyInline(`os.remove(f"{d}/{name}")`),
		"division":               pyInline("n = a / b\nos.unlink(t)"),
		"approximate number":     pyInline("print('~80 rows')\nos.unlink(t)"),
		"escaped quotes":         `python3 -c "import os; os.remove(\"/tmp/x\")"`,
		"argv":                   `python3 -c 'import sys, os; os.remove(sys.argv[1])' /tmp/x`,
		"shell variable":         `D=/tmp/x; python3 -c "import shutil; shutil.rmtree('$D')"`,
		"unresolved":             pyInline(`os.remove(sys.argv[1])`),
	} {
		block, audit, ctx := pythonDeleteRules(cmd)
		if block || !audit {
			t.Errorf("%s: block=%v audit=%v, want the AUDIT rule alone: %q", name, block, audit, cmd)
		}
		if slices.ContainsFunc(ctx.Intents, func(i CommandIntent) bool { return i.Risk == "critical" }) {
			t.Errorf("%s: critical-risk intent, which the pack backstops BLOCK on: %q", name, cmd)
		}
	}
}

// TestPythonDelete_AcceptedGaps_5212 pins what the rule does not resolve.
// BLOCK rows name a dangerous path for another purpose, and main BLOCKed them
// too. AUDIT rows are dangerous targets that the text does not spell out, or
// whose rm twin is AUDIT. Closing one is a deliberate edit here and in ADR-022.
func TestPythonDelete_AcceptedGaps_5212(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		block     bool
	}{
		{"home in a variable, child deleted", pyInline("h = os.path.expanduser('~')\nos.remove(h + '/dev/x')"), true},
		{"system file read, temp deleted", pyInline("open('/etc/hosts')\nos.unlink(tmp)"), true},
		{"under a scratch root", pyInline(`shutil.rmtree(f"{work}/etc")`), true},
		{"child of the root", pyInline(`shutil.rmtree('/' + name)`), true},
		{"guard", pyInline("if d != '/': shutil.rmtree(d)"), true},
		{"program under /usr run", pyInline("run(['/usr/bin/git', 'status'])\nos.unlink(tmp)"), true},
		{"program prefix (golden rows c087aea9, 9aba5221)", pyInline("run([root + '/bin/' + name])\nos.unlink(s)"), true},
		{"comment", pyInline("# never '/'\nshutil.rmtree(d)"), true},
		{"directory to run in", pyInline("run(cmd, cwd='/')\nos.unlink(tmp)"), true},
		{"file named tilde (golden row 1f996f67)", pyInline("os.makedirs(os.path.join(d, '~'))\nshutil.rmtree(d)"), true},

		{"computed string", pyInline(`shutil.rmtree(chr(47) + 'etc')`), false},
		{"joined from parts", pyInline(`shutil.rmtree('/'.join(['', 'etc']))`), false},
		{"split mid-word", pyInline(`shutil.rmtree('/e' 'tc')`), false},
		{"cwd set by the shell", `cd / && python3 -c "import shutil; shutil.rmtree('etc')"`, false},
		{"shell loop variable", `for d in /etc /usr; do python3 -c "import shutil; shutil.rmtree('$d')"; done`, false},
		{"shell positional parameter", `set -- /etc; python3 -c "import shutil, sys; shutil.rmtree(sys.argv[1])" "$1"`, false},
		{"stdin", `cat list | python3 -c "import shutil; shutil.rmtree(input())"`, false},
		{"program file", pyInline(`os.remove('/bin/ls')`), false},
		{"Windows system directory", pyInline(`shutil.rmtree(r'C:\Windows')`), false},
	} {
		if block, audit, _ := pythonDeleteRules(tc.cmd); block != tc.block || audit == tc.block {
			t.Errorf("%s: block=%v audit=%v, pinned block=%v: %q", tc.name, block, audit, tc.block, tc.cmd)
		}
	}
}

// TestPythonDelete_DataIsNotJudged: a program written to a file as data fires
// neither rule and publishes no path (#3054).
func TestPythonDelete_DataIsNotJudged(t *testing.T) {
	for _, target := range []string{"/tmp/x", "/etc"} {
		cmd := "cat > notes.md <<'EOF'\npython3 - <<'PY'\nimport shutil\nshutil.rmtree('" + target + "')\nPY\nEOF"
		if block, audit, ctx := pythonDeleteRules(cmd); block || audit || len(ctx.MaterializedPaths) > 0 {
			t.Errorf("block=%v audit=%v paths=%q, want none: %q", block, audit, ctx.MaterializedPaths, cmd)
		}
	}
}

// TestPythonDelete_PathsReachProtectedPathCheck: the paths a deleting program
// names go to the engine's protected-path check, which knows the configured
// patterns; a program that deletes nothing adds none.
func TestPythonDelete_PathsReachProtectedPathCheck(t *testing.T) {
	const want = "~/.keys-dir"
	_, _, ctx := pythonDeleteRules(pyInline("p = os.path.join(os.path.expanduser('~'), '.keys-dir')\nshutil.rmtree(p)"))
	if !slices.Contains(ctx.MaterializedPaths, want) {
		t.Errorf("MaterializedPaths = %q, want %q among them", ctx.MaterializedPaths, want)
	}
	_, _, ctx = pythonDeleteRules(pyInline("p = os.path.join(os.path.expanduser('~'), '.keys-dir')\nprint(p)"))
	if slices.Contains(ctx.MaterializedPaths, want) {
		t.Errorf("a program that deletes nothing published %q", ctx.MaterializedPaths)
	}
}
