package analyzer

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

func TestLineReach(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    int
	}{
		{`curl .*evil`, 0},
		{`curl [^\n;]*evil`, 0},
		{`curl\s+evil`, 1},
		{`curl\s+-s\s+evil`, 2},
		{`curl(?:\s*\n)+evil`, 1}, // whitespace alone crosses blank lines only
		{`a\nb\nc`, 2},
		{`a[\s;]b`, 1},
		{`(?s)a.b`, 1},
		{`a(?:\s+b|\s+c\s+d)`, 2},
		{`a(?:\s+c\s+d|\s+b)`, 2}, // the widest branch counts wherever it stands
		{`a(?:\s+\S+){0,3}b`, 3},
		{`a(?:\s+b)?`, 1},
		{`^\s*a$`, 1},
		{`a[^;]*b`, unboundedReach},
		{`a(?:\S+\s+)*b`, unboundedReach},
		{`a\s+b[^;]*c\s+d`, unboundedReach}, // no bounded part gives the whole a bound
		{`a(?:\s+b|[^;]*c|\s+d)`, unboundedReach},
		{`(?s)a.*b`, unboundedReach},
		{`a[\s;]*b`, unboundedReach},
		{`a(?:\s+\S+){2,}b`, unboundedReach},
		{`a[\s\S]{0,300}b`, unboundedReach}, // over maxLineReach
		{`a(`, unboundedReach},              // does not parse
	} {
		if got := lineReach(tc.pattern); got != tc.want {
			t.Errorf("lineReach(%q) = %d, want %d", tc.pattern, got, tc.want)
		}
	}
}

// TestSeamWindows_HoldEveryMatch states the whole claim of seamForm as a
// property: whenever a pattern has a bound, misses the base and matches the
// alternative, it matches one of the alternative's windows. Bases,
// alternatives (one to three stretches cut out, as a brace group cuts them)
// and patterns are random over a small alphabet, so newlines, blank lines and
// assertions meet the seams often. The floor keeps the test from passing on
// draws that never ask the question.
func TestSeamWindows_HoldEveryMatch(t *testing.T) {
	rng := rand.New(rand.NewSource(5417))
	rounds, floor := 300000, 1200
	if testing.Short() {
		rounds, floor = 50000, 200
	}
	asked := 0
	for i := 0; i < rounds; i++ {
		pattern := randomPattern(rng, 1+rng.Intn(5))
		reach := lineReach(pattern)
		if reach == unboundedReach {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			t.Fatalf("pattern %q: %v", pattern, err)
		}
		base := randomText(rng, 8+rng.Intn(50))
		form := base
		for n := 1 + rng.Intn(3); n > 0 && len(form) > 2; n-- {
			lo := rng.Intn(len(form))
			hi := lo + 1 + rng.Intn(len(form)-lo)
			form = form[:lo] + form[hi:]
		}
		if form == base || re.MatchString(base) || !re.MatchString(form) {
			continue
		}
		asked++
		lines := strings.Split(base, "\n")
		found := false
		windows := newSeamForm(form, lines, lineIndex(lines)).around(reach)
		for _, w := range windows {
			found = found || re.MatchString(w)
		}
		if !found {
			t.Fatalf("pattern %q (reach %d) matches the alternative and no window\nbase %q\nform %q\nwindows %q", pattern, reach, base, form, windows)
		}
	}
	if asked < floor {
		t.Fatalf("only %d of %d draws missed the base and matched the alternative, want at least %d", asked, rounds, floor)
	}
	t.Logf("%d of %d draws missed the base and matched the alternative", asked, rounds)
}

// longScriptWithMultiLineGroups is a made-up script of about size bytes that
// writes a program file. Its first four brace "groups" are object literals
// over several lines, so its alternatives are 16 near-copies of the text, each
// with fewer lines than the text (#5417).
func longScriptWithMultiLineGroups(size int) string {
	var sb strings.Builder
	sb.WriteString("cat > app.js <<'EOF'\n")
	for i := 0; sb.Len() < size; i++ {
		fmt.Fprintf(&sb, "const part%d = {\n  name: 'part %d',\n  size: %d\n}\n", i, i, i*7)
		fmt.Fprintf(&sb, "// Step %d reads the next page, then keeps the total for the report.\nshow(part%d.name + ' of ' + total)\n\n", i, i)
	}
	sb.WriteString("EOF\nnode --check app.js\n")
	return sb.String()
}

// TestSeamWindows_TestedTextStaysSmall is the fitness function of #5417: how
// many whole alternatives the analyzer runs a rule's regex on, for one long
// script. Before seams it was every rule on every alternative.
func TestSeamWindows_TestedTextStaysSmall(t *testing.T) {
	cmd := longScriptWithMultiLineGroups(20000)
	if n := len(shellparse.ExpandBraces(cmd)); n != 16 {
		t.Fatalf("the script has %d brace alternatives, want 16: it no longer exercises the seams", n)
	}
	rules := []RegexRule{
		{ID: "t-none", Decision: "BLOCK", Regex: `zzfetch .*zzrun`},
		{ID: "t-two", Decision: "BLOCK", Regex: `zzfetch\s+-s\s+zzrun`},
		{ID: "t-group", Decision: "BLOCK", Regex: `(?:zzfetch|total)\s+(?:-\w+\s+){0,2}zzrun`},
	}
	count := func(rules ...RegexRule) int {
		n := 0
		onWholeAlternative = func() { n++ }
		defer func() { onWholeAlternative = nil }()
		NewRegexAnalyzer(rules).Analyze(&AnalysisContext{RawCommand: cmd})
		return n
	}
	if n := count(rules...); n != 0 {
		t.Errorf("%d whole-text tests of an alternative for rules whose match is bounded, want 0", n)
	}
	// Control: the counter counts, and a rule with no bound still reads every
	// alternative whole.
	if n := count(RegexRule{ID: "t-any", Decision: "BLOCK", Regex: `zzfetch[^;]*zzrun`}); n < 16 {
		t.Errorf("%d whole-text tests for a rule with no bound, want at least 16", n)
	}
}

// TestWindows_FoldOnlyRuneKeepsTheWindow: one long s or Kelvin sign anywhere in
// a script, a comment included, must not send every rule back to every whole
// alternative. That is a cheap way to run out the hook's time, and an answer
// that comes too late is an AUDIT (Opus pass 2 on #5417). It counts reads.
func TestWindows_FoldOnlyRuneKeepsTheWindow(t *testing.T) {
	filler := strings.Repeat("echo step, then read the next page\n", 150)
	oneLine := "bash <<'EOF'\n" + filler + "echo x0 {i0,i1,i2,i3}/k\n" + filler + "EOF"
	rules := []RegexRule{
		{ID: "t-fold", Decision: "BLOCK", Regex: `(?i)zzask\s+zzrun`},
		{ID: "t-exact", Decision: "BLOCK", Regex: `zzfetch\s+-s\s+zzrun`},
	}
	count := func(cmd string) int {
		n := 0
		onWholeAlternative = func() { n++ }
		defer func() { onWholeAlternative = nil }()
		NewRegexAnalyzer(rules).Analyze(&AnalysisContext{RawCommand: cmd})
		return n
	}
	for name, script := range map[string]string{
		"group on one line": oneLine,
		"groups over lines": longScriptWithMultiLineGroups(12000),
	} {
		for _, char := range []string{"k", "\u212a", "\u017f"} {
			cmd := strings.Replace(script, "EOF'\n", "EOF'\n# about "+char+"\n", 1)
			if n := count(cmd); n != 0 {
				t.Errorf("%s, %+q in a comment: %d whole-text tests of an alternative, want 0", name, char, n)
			}
			// Control: with windows off the same script is read whole.
			restore := SetWholeTextAlternativesForTest(true)
			if n := count(cmd); n < 4*len(rules) {
				t.Errorf("%s, %+q, windows off: %d whole-text tests, want at least %d", name, char, n, 4*len(rules))
			}
			restore()
		}
	}
}

// TestWindows_BaseIsAskedExactly: the match stands in unchanged text, spelled
// with a long s, and the plain word appears only in an alternative, far from
// it. The alternative's whole text fires, so its base has to be reported as
// matching: no window holds the match.
func TestWindows_BaseIsAskedExactly(t *testing.T) {
	rule := RegexRule{ID: "t-base", Decision: "BLOCK", Regex: `(?i)zz\s+zzbaserun`}
	script := func(word string) string {
		return "bash <<'EOF'\nzz " + word + "\n" + strings.Repeat("echo step\n", 6) + "echo zzbase{run,x}\nEOF"
	}
	if runRegexAnalyzer(rule, script("zzba\u017ferun")) == nil {
		t.Error("long s in the base: the rule did not fire")
	}
	// Control: without the match in the base, the plain word alone is nothing.
	if runRegexAnalyzer(rule, script("other")) != nil {
		t.Error("no match in the base: the rule fired")
	}
}

// TestSeamWindows_RuleStillFires: the match exists only in an alternative of a
// group that spans lines, once at the seam and once far past any window.
func TestSeamWindows_RuleStillFires(t *testing.T) {
	filler := strings.Repeat("echo step\n", 12)
	long := strings.Repeat("echo step\n", minSeamText/10) // so the alternative is long enough for windows
	at := func(tail string) string {
		return "bash <<'EOF'\n" + long + "zzfetch ~/.{zz,\nqq,\nww}/k" + tail + "\nEOF"
	}
	for _, tc := range []struct{ name, regex, cmd string }{
		{"on the seam's own line", `zzfetch ~/\.zz/k`, at("")},
		{"two lines past the seam", `~/\.zz/k\s+zza\s+zzb`, at("\n\nzza\n\n\nzzb")},
		{"no bound, twelve lines past the seam", `~/\.zz/k[^;]*zzb`, at("\n" + filler + "zzb")},
	} {
		rule := RegexRule{ID: "t-seam", Decision: "BLOCK", Regex: tc.regex}
		if regexp.MustCompile(tc.regex).MatchString(tc.cmd) {
			t.Fatalf("%s: the regex matches the text as written, so the test asks nothing", tc.name)
		}
		if runRegexAnalyzer(rule, tc.cmd) == nil {
			t.Errorf("%s: the rule did not fire", tc.name)
		}
	}
}

// TestSeamWindows_EachRuleHasItsOwnReach: two rules of different reach share
// one alternative. Windows cut for the narrow rule must not answer for the
// wide one, in either order.
func TestSeamWindows_EachRuleHasItsOwnReach(t *testing.T) {
	cmd := "bash <<'EOF'\n" + strings.Repeat("echo step\n", minSeamText/10) + "zzfetch ~/.{zz,\nqq,\nww}/k\nzza\nzzb\nEOF"
	narrow := RegexRule{ID: "t-narrow", Decision: "BLOCK", Regex: `~/\.zz/k zznone`}
	wide := RegexRule{ID: "t-wide", Decision: "BLOCK", Regex: `~/\.zz/k\s+zza\s+zzb`}
	if a, b := lineReach(narrow.Regex), lineReach(wide.Regex); a != 0 || b != 2 {
		t.Fatalf("reaches %d and %d, want 0 and 2", a, b)
	}
	for _, rules := range [][]RegexRule{{narrow, wide}, {wide, narrow}} {
		found := NewRegexAnalyzer(rules).Analyze(&AnalysisContext{RawCommand: cmd})
		if len(found) != 1 || found[0].RuleID != "t-wide" {
			t.Errorf("rules %s, %s: findings %v, want t-wide alone", rules[0].ID, rules[1].ID, found)
		}
	}
}

// TestSeamWindows_PastTheCapKeepsWholeText: a text built so that its lines
// pair badly has more than maxSeams seams and no window. The rule still has to
// be tested, on the whole alternative.
func TestSeamWindows_PastTheCapKeepsWholeText(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	noise := func() string {
		var sb strings.Builder
		for i := 0; i < 700; i++ {
			sb.WriteString([]string{"echo a\n", "echo b\n"}[rng.Intn(2)])
		}
		return sb.String()
	}
	cmd := "bash <<'EOF'\nzzfetch ~/.{zz,\n" + noise() + "}/k\n" + noise() + "EOF"
	alternatives := shellparse.ExpandBraces(cmd)
	lines := strings.Split(cmd, "\n")
	if len(alternatives) != 2 || newSeamForm(alternatives[0], lines, lineIndex(lines)) != nil {
		t.Fatalf("%d alternatives, want 2 with the first past the cap", len(alternatives))
	}
	if runRegexAnalyzer(RegexRule{ID: "t-cap", Decision: "BLOCK", Regex: `zzfetch ~/\.zz/k`}, cmd) == nil {
		t.Error("the rule did not fire on an alternative without windows")
	}
}

func randomText(rng *rand.Rand, n int) string {
	const alphabet = "aabb;  \n\n\n\t"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return string(b)
}

func randomPattern(rng *rand.Rand, atoms int) string {
	pool := []string{"a", "b", ";", " ", `\s`, `\s+`, `\s*`, `\n`, `.`, `.*`, `\S+`, `[\s;]`, `[^\n;]*`,
		`^`, `$`, `\b`, `\B`, `\A`, `\z`, `(?m:^)`, `(?m:$)`, `(?:a|\s+b)`, `(?:\s+\S+){0,2}`, `(?s:.)`, `(?:\s*\n)+`}
	var sb strings.Builder
	for ; atoms > 0; atoms-- {
		sb.WriteString(pool[rng.Intn(len(pool))])
	}
	return sb.String()
}
