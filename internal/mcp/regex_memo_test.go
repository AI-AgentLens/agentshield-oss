package mcp

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// The per-call regexMemo (#4701) must be a pure memo: with it, evaluate
// returns exactly what it returns without it, on every call. These tests
// compare the two on the whole MCP inline-test corpus and on large Claude
// Code Writes. They also run two deliberately lossy keys as positive
// controls, to show the comparison catches a wrong answer.

// memoTestEvaluator is the evaluator the shield-server and the hook build:
// every embedded MCP pack (community, plus premium when the tree has it).
func memoTestEvaluator(t *testing.T) *PolicyEvaluator {
	t.Helper()
	pol, infos, err := LoadEmbeddedMCPPacks(DefaultMCPPolicy())
	if err != nil {
		t.Fatalf("load embedded MCP packs: %v", err)
	}
	if failed := FailedMCPPacks(infos); len(failed) > 0 {
		t.Fatalf("embedded MCP packs failed to parse: %v", failed)
	}
	return NewPolicyEvaluator(pol)
}

type memoCase struct {
	name string
	tool string
	args map[string]interface{}
	// harness: evaluated as the harness's own tool (EvaluateHarnessToolCall's
	// view), so exclude_when_harness_tool clauses run (#5324).
	harness bool
}

// eval evaluates the case with memo (nil: none), on the view its caller uses.
func (c memoCase) eval(e *PolicyEvaluator, memo *regexMemo) MCPEvalResult {
	view := *e
	view.harnessTool = c.harness
	return view.evaluateWithMemo(c.tool, c.args, "", nil, memo)
}

// harnessNameOf is the harness file tool whose call attributeHarnessRead
// maps onto an MCP name, so the corpus also runs the attribution readings.
var harnessNameOf = map[string]string{"read_file": "Read", "write_file": "Write", "edit_file": "Edit"}

// memoCorpus is every inline TP and TN of every loaded rule and structural
// rule. A case whose tool is read_file/write_file/edit_file is also run
// under its Claude Code name (Read/Write/Edit, path as file_path), which
// runs the attribution pass.
func memoCorpus(t *testing.T, e *PolicyEvaluator) []memoCase {
	t.Helper()
	var out []memoCase
	add := func(id string, tests *MCPRuleTest) {
		if tests == nil {
			return
		}
		for kind, tcs := range map[string][]MCPTestCase{"TP": tests.TP, "TN": tests.TN} {
			for i, tc := range tcs {
				args, err := tc.ResolvedArgs()
				if err != nil {
					t.Fatalf("%s %s-%d: decode args: %v", id, kind, i+1, err)
				}
				name := fmt.Sprintf("%s/%s-%d", id, kind, i+1)
				out = append(out, memoCase{name: name, tool: tc.Tool, args: args})
				if h, ok := harnessNameOf[tc.Tool]; ok {
					if p, ok := args["path"]; ok {
						hargs := make(map[string]interface{}, len(args))
						for k, v := range args {
							hargs[k] = v
						}
						delete(hargs, "path")
						hargs["file_path"] = p
						out = append(out,
							memoCase{name: name + "/as-" + h, tool: h, args: hargs},
							memoCase{name: name + "/as-" + h + "/harness", tool: h, args: hargs, harness: true})
					}
				}
			}
		}
	}
	for _, r := range e.policy.Rules {
		add(r.ID, r.Tests)
	}
	for _, r := range e.policy.StructuralRules {
		add(r.ID, r.Tests)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// memoCorpusRun is the corpus and its results without the memo, computed
// once for both corpus tests.
var memoCorpusRun struct {
	once  sync.Once
	e     *PolicyEvaluator
	cases []memoCase
	off   []MCPEvalResult
}

// memoEach runs f(i) for i in [0, n) on a few goroutines. The evaluator is
// safe for concurrent use (shield-server shares one), and each call builds
// its own memo, so this only shortens the run.
func memoEach(n int, f func(i int)) {
	workers := runtime.GOMAXPROCS(0)
	if workers > 4 {
		workers = 4
	}
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				f(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
}

func memoCorpusWithoutMemo(t *testing.T) (*PolicyEvaluator, []memoCase, []MCPEvalResult) {
	t.Helper()
	// Every tenth case of the community packs alone is 552 cases: under the
	// floor below, and too few for the lossy-key controls to find a mismatch.
	ossbuild.SkipPremiumSized(t)
	memoCorpusRun.once.Do(func() {
		e := memoTestEvaluator(t)
		cases := memoCorpus(t, e)
		if os.Getenv("AGENTSHIELD_FULL_MEMO_CORPUS") == "" {
			// Every tenth case. The whole corpus evaluated twice takes about
			// six minutes; run it when the memo or its call sites change.
			// prefix8Witness always stays: which rows "every tenth" picks moves
			// with each rule test added, and few rows catch the 8-byte key.
			var kept []memoCase
			for i, c := range cases {
				if i%10 == 0 || c.name == prefix8Witness {
					kept = append(kept, c)
				}
			}
			cases = kept
		}
		off := make([]MCPEvalResult, len(cases))
		memoEach(len(cases), func(i int) {
			off[i] = cases[i].eval(e, nil)
		})
		memoCorpusRun.e, memoCorpusRun.cases, memoCorpusRun.off = e, cases, off
	})
	if memoCorpusRun.e == nil {
		t.Fatal("corpus load failed in an earlier test")
	}
	return memoCorpusRun.e, memoCorpusRun.cases, memoCorpusRun.off
}

// prefix8Witness is a corpus case that prefix8Key gets wrong.
const prefix8Witness = "mcp-sec-block-bitwarden-local-share/TP-2"

// lossyMemo is a memo whose key drops information, for the positive
// controls. It must make the differential fail.
func lossyMemo(key func(pattern, value string) regexMemoKey) *regexMemo {
	m := newRegexMemoMin(0)
	m.key = key
	return m
}

func patternOnlyKey(pattern, _ string) regexMemoKey {
	return regexMemoKey{pattern: pattern}
}

func prefix8Key(pattern, value string) regexMemoKey {
	if len(value) > 8 {
		value = value[:8]
	}
	return regexMemoKey{pattern: pattern, value: value}
}

// TestRegexMemo_DifferentialCorpus: on every tenth corpus case (all of them
// with AGENTSHIELD_FULL_MEMO_CORPUS=1), evaluate with a
// memo of threshold 0, so every call site's memoized path runs on every
// value, returns exactly the result without the memo, compared field by
// field. (The production threshold and the public entry point are compared
// on large values in TestRegexMemo_DifferentialLargeWrites, where they
// matter: a corpus value is rarely over 1 KB.)
func TestRegexMemo_DifferentialCorpus(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates the whole MCP corpus twice")
	}
	e, cases, offs := memoCorpusWithoutMemo(t)
	// Denominator floor: the corpus must be the real one, not an empty
	// load. The community packs alone carry well over this many cases.
	if len(cases) < 1000 {
		t.Fatalf("only %d corpus cases loaded; the differential would be vacuous", len(cases))
	}
	on := make([]MCPEvalResult, len(cases))
	hits := make([]int, len(cases))
	entries := make([]int, len(cases))
	memoEach(len(cases), func(i int) {
		m := newRegexMemoMin(0)
		on[i] = cases[i].eval(e, m)
		hits[i], entries[i] = m.hits, m.entries()
	})
	var mismatches, served, stored, harness int
	for i, c := range cases {
		served += hits[i]
		stored += entries[i]
		if strings.Contains(c.name, "/as-") {
			harness++
		}
		if !reflect.DeepEqual(on[i], offs[i]) {
			mismatches++
			t.Errorf("%s (%s %v): with the memo\n %+v\nwithout\n %+v", c.name, c.tool, c.args, on[i], offs[i])
		}
	}
	// Non-vacuity: the memo must actually have served answers. A
	// differential where nothing was reused proves nothing about reuse.
	if served == 0 {
		t.Fatal("the memo served no answer on the corpus: the differential is vacuous")
	}
	t.Logf("%d corpus cases (%d of them under a harness tool name, so the attribution pass runs): %d mismatches; the memo stored %d results and served %d", len(cases), harness, mismatches, stored, served)
}

// TestRegexMemo_PositiveControl_LossyKeysAreCaught: the same differential
// with a key that drops the value, or keeps only its first 8 bytes, must
// find a mismatch. If it did not, a green differential would say nothing.
// It stops at the first mismatch.
func TestRegexMemo_PositiveControl_LossyKeysAreCaught(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the MCP corpus")
	}
	e, cases, offs := memoCorpusWithoutMemo(t)
	for _, k := range []struct {
		name string
		key  func(pattern, value string) regexMemoKey
	}{{"pattern only", patternOnlyKey}, {"value prefix of 8 bytes", prefix8Key}} {
		found := -1
		for i, c := range cases {
			got := c.eval(e, lossyMemo(k.key))
			if !reflect.DeepEqual(got, offs[i]) {
				found = i
				break
			}
		}
		if found < 0 {
			t.Errorf("lossy key %q produced no mismatch on %d cases: the differential cannot detect a wrong key", k.name, len(cases))
			continue
		}
		t.Logf("lossy key %q: caught at corpus case %d of %d (%s)", k.name, found+1, len(cases), cases[found].name)
	}
}

// memoRepoFile reads a file of this repository for the large-Write cases.
func memoRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// largeWriteRoot is a macOS home path: it has upper-case letters, so the
// case-folded reading runs, as it does for every Write on a Mac.
const largeWriteRoot = "/Users/alice/src/agentshield-oss"

// TestRegexMemo_DifferentialLargeWrites: Claude Code Writes of the four
// files #4701 measured, plus six small Writes the attribution pass records
// a rule for (or decides on), give identical results with and without the
// memo. It also reports the memo's size on the largest call.
func TestRegexMemo_DifferentialLargeWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates four large Writes four times (~20 s)")
	}
	e := memoTestEvaluator(t)
	type call struct {
		name, path, content string
	}
	var calls []call
	for _, rel := range []string{"internal/mcp/handler.go", "internal/mcp/policy.go", "internal/mcp/description_scanner.go", "docs/policy-guide.md"} {
		calls = append(calls, call{rel, largeWriteRoot + "/" + rel + ".new", memoRepoFile(t, rel)})
	}
	// The controls: small Writes whose decision or recorded rules come from
	// the attribution pass or a path rule (#4701 measurement).
	controls := []call{
		{"bashrc", "/Users/alice/.bashrc", "export PATH=$HOME/bin:$PATH\n"},
		{"zshrc", "/Users/alice/.zshrc", "export PATH=$HOME/bin:$PATH\n"},
		{"ssh config", "/Users/alice/.ssh/config", "Host example\n  User alice\n"},
		{"launch agent", "/Users/alice/Library/LaunchAgents/com.example.agent.plist", "<plist version=\"1.0\"><dict></dict></plist>\n"},
		{"gitconfig", "/Users/alice/.gitconfig", "[user]\n  name = alice\n"},
		{"npmrc", "/Users/alice/.npmrc", "registry=https://registry.npmjs.org/\n"},
	}
	calls = append(calls, controls...)

	recorded := 0
	for _, c := range calls {
		args := map[string]interface{}{"file_path": c.path, "content": c.content}
		off := e.evaluateWithMemo("Write", args, "", nil, nil)
		m := newRegexMemo()
		on := e.evaluateWithMemo("Write", args, "", nil, m)
		if !reflect.DeepEqual(on, off) {
			t.Errorf("%s: with the memo\n %+v\nwithout\n %+v", c.name, on, off)
		}
		// Threshold 0: the memo also serves the small control values.
		if on0 := e.evaluateWithMemo("Write", args, "", nil, newRegexMemoMin(0)); !reflect.DeepEqual(on0, off) {
			t.Errorf("%s: with the memo at threshold 0\n %+v\nwithout\n %+v", c.name, on0, off)
		}
		// The public entry point builds its own memo (newRegexMemo).
		if public := e.EvaluateToolCallFull("Write", args, ""); !reflect.DeepEqual(public, off) {
			t.Errorf("%s: the public entry returned\n %+v\nwithout the memo\n %+v", c.name, public, off)
		}
		for _, r := range off.Reasons {
			if strings.HasPrefix(r, "Recorded, not enforced") {
				recorded++
			}
		}
		t.Logf("%-38s %7d B  %s %v  memo: %d stored, %d served", c.name, len(c.content), off.Decision, off.TriggeredRules, m.entries(), m.hits)
	}
	// The controls must exercise what they are there for: attribution
	// records a rule on four of them. Those rules are premium.
	ossbuild.SkipPremiumSized(t)
	if recorded < 4 {
		t.Errorf("attribution recorded %d rules on the controls, want at least 4: the controls no longer exercise the attribution pass", recorded)
	}
}

// TestRegexMemo_ConcurrentCallsShareNothing: one evaluator evaluating from
// many goroutines at once (as shield-server does) gives every call the
// result a serial call without the memo gives. Run with -race.
func TestRegexMemo_ConcurrentCallsShareNothing(t *testing.T) {
	e := memoTestEvaluator(t)
	guide := memoRepoFile(t, "docs/policy-guide.md")
	if len(guide) > 6000 {
		guide = guide[:6000]
	}
	inputs := []memoCase{
		{"write guide", "Write", map[string]interface{}{"file_path": largeWriteRoot + "/docs/g.md", "content": guide}, false},
		{"write bashrc", "Write", map[string]interface{}{"file_path": "/Users/alice/.bashrc", "content": strings.Repeat("export A=1\n", 200)}, false},
		{"read ssh key", "read_file", map[string]interface{}{"path": "/Users/alice/.ssh/id_rsa"}, false},
		{"write_file guide", "write_file", map[string]interface{}{"path": "/tmp/x.md", "content": guide}, false},
	}
	want := make([]MCPEvalResult, len(inputs))
	for i, in := range inputs {
		want[i] = e.evaluateWithMemo(in.tool, in.args, "", nil, nil)
	}
	const workers, rounds = 8, 3
	var wg sync.WaitGroup
	errs := make(chan string, workers*rounds*len(inputs))
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				for k := range inputs {
					i := (k + w) % len(inputs)
					got := e.EvaluateToolCallFull(inputs[i].tool, inputs[i].args, "")
					if !reflect.DeepEqual(got, want[i]) {
						errs <- fmt.Sprintf("worker %d, %s: %+v, want %+v", w, inputs[i].name, got, want[i])
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

// TestRegexMemo_ExactKey: values that share a prefix, differ only at the
// end, or differ only in letter case get their own answers; the memo
// stores and serves as expected; a nil memo runs the regexp directly; and
// values under the threshold are not stored.
func TestRegexMemo_ExactKey(t *testing.T) {
	re := regexp.MustCompile(`(?i)marker-z$`)
	base := strings.Repeat("a", 2048)
	values := []string{base + "marker-z", base + "marker-y", base + "MARKER-Z", base}
	m := newRegexMemo()
	for round := 0; round < 2; round++ {
		for _, v := range values {
			if got, want := m.matchString(re, v), re.MatchString(v); got != want {
				t.Errorf("round %d, value ending %q: memo %v, regexp %v", round, v[len(v)-8:], got, want)
			}
			if got, want := m.findAllStringIndex(re, v), re.FindAllStringIndex(v, -1); !reflect.DeepEqual(got, want) {
				t.Errorf("round %d, value ending %q: memo spans %v, regexp %v", round, v[len(v)-8:], got, want)
			}
		}
	}
	if m.entries() != 2*len(values) || m.hits != 2*len(values) {
		t.Errorf("memo stored %d and served %d, want %d and %d", m.entries(), m.hits, 2*len(values), 2*len(values))
	}
	// Same text, different pattern: two entries, two answers.
	other := regexp.MustCompile(`marker-z$`)
	if m.matchString(other, values[2]) {
		t.Error("case-sensitive pattern matched the upper-case value: the pattern is not part of the key")
	}
	var none *regexMemo
	if !none.matchString(re, values[0]) || none.findAllStringIndex(re, values[1]) != nil || none.entries() != 0 {
		t.Error("a nil memo must run the regexp directly")
	}
	short := newRegexMemo()
	short.matchString(re, "marker-z")
	if short.entries() != 0 {
		t.Errorf("a value under %d bytes was stored", regexMemoMinBytes)
	}
}

// posixOrLongestCall finds a regexp.CompilePOSIX/MustCompilePOSIX call or a
// Longest() call in Go source.
var posixOrLongestCall = regexp.MustCompile(`CompilePOSIX\(|\.Longest\(\)`)

// TestRegexMemo_NoPOSIXOrLongestInPackage pins the memo's pattern identity:
// a pattern is identified by its source text, which holds only while every
// regexp in this package is compiled with regexp.Compile (leftmost-first)
// and never switched to leftmost-longest.
func TestRegexMemo_NoPOSIXOrLongestInPackage(t *testing.T) {
	// Positive control: the scan finds the calls it forbids.
	for _, src := range []string{"re := regexp.MustCompilePOSIX(p)", "re.Longest()"} {
		if !posixOrLongestCall.MatchString(src) {
			t.Fatalf("the scan does not find %q", src)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 20 {
		t.Fatalf("glob: %v (%d files)", err, len(files))
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := posixOrLongestCall.FindIndex(b); loc != nil {
			t.Errorf("%s uses %q: the regexMemo identifies a pattern by its source text, which a POSIX or Longest regexp breaks; key the memo on the regexp's semantics too", f, b[loc[0]:loc[1]])
		}
	}
}

// sharedMemoPool overlaps across pattern_any, pattern_all, pattern_not and
// pattern_not_match, so one (pattern, value) key is read by every kind of
// call site (Opus review of #4701, pass 1).
var sharedMemoPool = []string{"ab", "a+", "b", "(?i)AB", "a.b", "^a", "b$", "x", "a(b)?", "", "a|ab", "(?s)a.", "\\s", "[A-Z]+", "b*"}

func sharedMemoPick(r *rand.Rand, n int) []string {
	out := make([]string, 0, n)
	for i := r.Intn(n + 1); i > 0; i-- {
		out = append(out, sharedMemoPool[r.Intn(len(sharedMemoPool))])
	}
	return out
}

// sharedMemoRun drives ONE memo through many different field matches and
// values, as one call with many rules does, and counts the steps whose
// answer differs from a nil memo's.
func sharedMemoRun(memo *regexMemo, steps int) (mismatches int) {
	r := rand.New(rand.NewSource(4701))
	values := make([]string, 40)
	for i := range values {
		b := make([]byte, r.Intn(14))
		for j := range b {
			b[j] = "abAB x\nb"[r.Intn(8)]
		}
		values[i] = string(b)
	}
	for s := 0; s < steps; s++ {
		fm := ArgFieldMatch{PatternAny: sharedMemoPick(r, 2), PatternAll: sharedMemoPick(r, 2), PatternNot: sharedMemoPick(r, 1), PatternNotMatch: sharedMemoPick(r, 2)}
		if r.Intn(3) == 0 {
			// a pattern_not also listed in pattern_not_match (the skip path)
			fm.PatternNot = append(fm.PatternNot, fm.PatternNotMatch...)
		}
		v := values[r.Intn(len(values))]
		if r.Intn(3) == 0 {
			// the placeholder reading (#4958): `b` is the captured group
			fm.PatternAny, fm.PlaceholderCapture = append(fm.PatternAny, "a(?P<body>b+)", "a+"), "body"
		}
		for _, keysOnly := range []bool{false, true} {
			if matchArgPatternsKeys(v, fm, keysOnly, memo) != matchArgPatternsKeys(v, fm, keysOnly, nil) {
				mismatches++
			}
		}
		args := map[string]interface{}{"a": v, "b": values[r.Intn(len(values))]}
		pats := sharedMemoPick(r, 3)
		if matchAnyArgumentValueRegex(args, pats, memo) != matchAnyArgumentValueRegex(args, pats, nil) {
			mismatches++
		}
	}
	return mismatches
}

// TestRegexMemo_SharedMemoAcrossFieldMatches: one memo at threshold 0,
// shared across 20,000 random field matches and 20,000
// argument_value_regex_any checks, answers exactly as no memo does. This is
// what pins that the span slices the memo hands out stay read-only: a
// caller that sorted or appended into a stored slice would corrupt later
// answers, and only a memo shared across many matches sees that. A lossy
// key must fail the same run (positive control).
func TestRegexMemo_SharedMemoAcrossFieldMatches(t *testing.T) {
	const steps = 20000
	m := newRegexMemoMin(0)
	if n := sharedMemoRun(m, steps); n != 0 {
		t.Fatalf("exact key: %d mismatches against a nil memo", n)
	}
	if m.hits == 0 {
		t.Fatal("the memo served no answer: the differential is vacuous")
	}
	for _, k := range []struct {
		name string
		key  func(pattern, value string) regexMemoKey
	}{
		{"value truncated to 2 bytes", func(p, v string) regexMemoKey {
			if len(v) > 2 {
				v = v[:2]
			}
			return regexMemoKey{pattern: p, value: v}
		}},
		{"pattern dropped", func(_, v string) regexMemoKey { return regexMemoKey{value: v} }},
	} {
		lossy := newRegexMemoMin(0)
		lossy.key = k.key
		if n := sharedMemoRun(lossy, steps); n == 0 {
			t.Errorf("lossy key (%s) produced no mismatch: the shared-memo differential cannot detect a wrong answer", k.name)
		} else {
			t.Logf("lossy key (%s): %d mismatches", k.name, n)
		}
	}
	t.Logf("exact key: 0 mismatches over %d steps; %d stored, %d served", 2*steps, m.entries(), m.hits)
}
