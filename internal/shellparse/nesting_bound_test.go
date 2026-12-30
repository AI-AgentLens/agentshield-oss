package shellparse

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// The nesting bound (#4788, ADR-067). Texts are generated: a deep fixture
// would be noise in the repo, and the hook reads test sources as commands.

func wrapped(open, middle, close string, n int) string {
	return strings.Repeat(open, n) + middle + strings.Repeat(close, n)
}

// nestedBackquotes is n backquote substitutions, each escaped once more than
// the one around it, which is how the parser reads nested ones.
func nestedBackquotes(n int) string {
	var b strings.Builder
	b.WriteString("echo ")
	for i := range n {
		b.WriteString(strings.Repeat(`\`, i) + "`echo ")
	}
	b.WriteString("a")
	for i := n - 1; i >= 0; i-- {
		b.WriteString(strings.Repeat(`\`, i) + "`")
	}
	return b.String()
}

// nestShapes are the constructs that nest, each exactly n levels deep.
var nestShapes = map[string]func(n int) string{
	"command substitution":   func(n int) string { return "echo " + wrapped("$(echo ", "a", ")", n) },
	"backquotes":             nestedBackquotes,
	"process substitution":   func(n int) string { return "cat " + wrapped("<(cat ", "a", ")", n) },
	"subshell":               func(n int) string { return wrapped("( ", "a", " )", n) },
	"block":                  func(n int) string { return wrapped("{ ", "a", "; }", n) },
	"function":               func(n int) string { return wrapped("f() { ", "a", "; }", n) },
	"function, bare body":    func(n int) string { return strings.Repeat("f() ", n-1) + "( a )" },
	"if, in the branch":      func(n int) string { return wrapped("if a; then ", "b", "; fi", n) },
	"if, in the condition":   func(n int) string { return wrapped("if ", "a", "; then b; fi", n) },
	"else, not elif":         func(n int) string { return wrapped("if a; then b; else ", "c", "; fi", n) },
	"while":                  func(n int) string { return wrapped("while a; do ", "b", "; done", n) },
	"until":                  func(n int) string { return wrapped("until a; do ", "b", "; done", n) },
	"for":                    func(n int) string { return wrapped("for i in 1; do ", "b", "; done", n) },
	"select":                 func(n int) string { return wrapped("select i in 1; do ", "b", "; done", n) },
	"case":                   func(n int) string { return wrapped("case x in x) ", "b", ";; esac", n) },
	"time":                   func(n int) string { return strings.Repeat("time ", n) + "a" },
	"coprocess":              func(n int) string { return strings.Repeat("copr"+"oc ", n) + "a" },
	"parameter expansion":    func(n int) string { return "echo " + wrapped("${x:-", "a", "}", n) },
	"arithmetic expansion":   func(n int) string { return "echo " + wrapped("$((", "1", "))", n) },
	"arithmetic parentheses": func(n int) string { return "echo $((" + wrapped("(", "1", ")", n-1) + "))" },
	"subscript":              func(n int) string { return "echo $((" + wrapped("a[", "1", "]", n-1) + "))" },
	"test parentheses":       func(n int) string { return "[[ " + wrapped("( ", "a", " )", n) + " ]]" },
	"continued keyword":      func(n int) string { return wrapped("i\\\nf a; then ", "b", "; fi", n) },
	"continued keyword, CR":  func(n int) string { return wrapped("i\\\r\nf a; then ", "b", "; fi", n) },
	"keyword with a NUL":     func(n int) string { return wrapped("wh\x00ile a; do ", "b", "; done", n) },
	"quoted, mixed": func(n int) string {
		return "echo " + wrapped("\"$(echo ${x:-", "a", "})\"", n/2) + strings.Repeat(" $( a )", n%2)
	},
}

// parsedPast parses text as every reading does and returns the bound's error.
func parsedPast(t *testing.T, text string) *ChainTooLongError {
	t.Helper()
	return GuardChainBound("", func() {
		if _, err := ParseText(text, syntax.Variant(syntax.LangBash)); err != nil {
			t.Fatalf("control: %.80q does not parse: %v", text, err)
		}
	})
}

// TestNesting_EveryConstructAtAndPastTheBound: 64 levels of any construct are
// parsed as before, 65 are refused. The byte count that decides whether the
// tree is measured at all is never below the depth.
func TestNesting_EveryConstructAtAndPastTheBound(t *testing.T) {
	for name, shape := range nestShapes {
		t.Run(name, func(t *testing.T) {
			if e := parsedPast(t, shape(MaxNesting)); e != nil {
				t.Errorf("at the bound: refused: %v", e)
			}
			past := MaxNesting + 1
			if name == "quoted, mixed" {
				past++ // two levels a step
			}
			e := parsedPast(t, shape(past))
			if e == nil || !strings.Contains(e.Nesting, "more than 64 levels") {
				t.Errorf("past the bound: %+v; want the nesting error", e)
			}
			for _, n := range []int{2, 10, 40} {
				text := shape(n)
				file, err := ParseText(text, syntax.Variant(syntax.LangBash))
				if err != nil {
					t.Fatal(err)
				}
				if nestsPast(file, n) || !nestsPast(file, n-1) {
					t.Errorf("%d levels are not measured as %d", n, n)
				}
				if !mayNestPast(text, n-1) {
					t.Errorf("mayNestPast(%d) is false on a text %d deep", n-1, n)
				}
			}
		})
	}
}

// TestNesting_LongIsNotDeep: what is long, or repeated side by side, or only
// quoted, is not nesting.
func TestNesting_LongIsNotDeep(t *testing.T) {
	const n = 1400
	for name, text := range map[string]string{
		"pipeline":             strings.Repeat("a $(b) | ", n) + "a",
		"and-or chain":         strings.Repeat("a && $(b) || ", n) + "a",
		"sum":                  "echo $((" + strings.Repeat("1+$(b)+", n) + "1))",
		"ternary chain":        "echo $((" + strings.Repeat("1?$(b):", n) + "1))",
		"elif chain":           "if a; then b; " + strings.Repeat("elif c; then d; ", n) + "else e; fi",
		"side by side":         "echo " + strings.Repeat("$(a) ${b:-c} `d` ", n),
		"plain variables":      "echo '((('; " + wrapped("$(echo $a ", "$b", ")", MaxNesting),
		"single quotes":        "echo '" + strings.Repeat("((({{{[[[$(`", n) + "'",
		"quoted heredoc":       "cat <<'E'\n" + strings.Repeat("f(g(h[{\"a\": [\n", n) + "E\n",
		"expanding heredoc":    "cat <<E\n" + strings.Repeat("f(g(h[{'a': [ $(b)\n", n) + "E\n",
		"comment":              "a # " + strings.Repeat("$(", n),
		"double-quoted opener": "echo \"" + strings.Repeat("(({[", n) + "\"",
	} {
		if !mayNestPast(text, MaxNesting) {
			t.Fatalf("%s: control: the byte count alone clears it, so the tree is not measured", name)
		}
		if e := parsedPast(t, text); e != nil {
			t.Errorf("%s: refused: %v", name, e)
		}
	}
}

// TestNesting_RejectedTextKeepsItsError: a text the parser rejects has no
// depth; it comes back with its error, as on main.
func TestNesting_RejectedTextKeepsItsError(t *testing.T) {
	text := "echo " + strings.Repeat("$(", 2000)
	var err error
	if e := GuardChainBound("", func() { _, err = ParseText(text, syntax.Variant(syntax.LangBash)) }); e != nil || err == nil {
		t.Errorf("bound %v, parse error %v; want no bound and an error", e, err)
	}
}

// TestNesting_CrashLimits: past the byte limits no parser runs, on any of the
// three ways to parse, whether or not the text is valid; at them the parser
// and a full walk of its tree stay inside the stack.
func TestNesting_CrashLimits(t *testing.T) {
	parse := map[string]func(string){
		"ParseText":            func(s string) { _, _ = ParseText(s, syntax.Variant(syntax.LangBash)) },
		"ParsePrinted":         func(s string) { _, _ = ParsePrinted(s, syntax.Variant(syntax.LangBash)) },
		"ParseStmtsUntilError": func(s string) { _, _ = ParseStmtsUntilError(s) },
	}
	for name, text := range map[string]string{
		"brackets, unclosed": strings.Repeat("(", 1_000_000),
		"one bracket over":   "echo '" + strings.Repeat("(", maxBrackets+1) + "'",
		"operators":          "echo $((" + strings.Repeat("!", 1_000_000) + "1))",
		"one operator over":  "echo '" + strings.Repeat("+", maxOperators+1) + "'",
		"keywords":           strings.Repeat("if ", 700_000),
		"split keywords":     strings.Repeat("i\\\nf ", 700_000),
	} {
		for how, run := range parse {
			if e := GuardChainBound("", func() { run(text) }); e == nil || !strings.Contains(e.Nesting, "too many to read safely") {
				t.Errorf("%s, %s: %v; want the parser's limit", name, how, e)
			}
		}
	}
	for name, text := range map[string]string{
		"brackets":  "echo $((" + wrapped("(", "1", ")", maxBrackets-2) + "))",
		"operators": "echo $((" + strings.Repeat("!", maxOperators) + "1))",
		"chain":     "echo $((" + strings.Repeat("1+", maxOperators) + "1))",
		"keywords":  strings.Repeat("time ", maxOperators) + "a",
	} {
		file, err := ParsePrinted(text, syntax.Variant(syntax.LangBash))
		if err != nil {
			t.Fatalf("%s at the limit: %v", name, err)
		}
		nodes := 0
		syntax.Walk(file, func(syntax.Node) bool { nodes++; return true })
		if nodes < maxBrackets {
			t.Errorf("control: %s: the walk saw %d nodes", name, nodes)
		}
	}
}

// TestNesting_ParsePrintedDoesNotMeasure: the dry run's own additions to a
// printed command are not the command's nesting.
func TestNesting_ParsePrintedDoesNotMeasure(t *testing.T) {
	text := nestShapes["block"](MaxNesting + 40)
	if parsedPast(t, text) == nil {
		t.Fatal("control: ParseText accepts the text")
	}
	if e := GuardChainBound("", func() {
		if _, err := ParsePrinted(text, syntax.Variant(syntax.LangBash)); err != nil {
			t.Error(err)
		}
	}); e != nil {
		t.Errorf("ParsePrinted refused it: %v", e)
	}
}

// TestRethrowNestingBound: only the nesting bound passes a recover that keeps
// an earlier result. The chain bound's answer there is unchanged.
func TestRethrowNestingBound(t *testing.T) {
	for _, c := range []struct {
		p    any
		want bool
	}{
		{&ChainTooLongError{Nesting: "nests"}, true},
		{&ChainTooLongError{Operators: 1}, false},
		{"another panic", false},
		{nil, false},
	} {
		raised := false
		func() {
			defer func() { raised = recover() != nil }()
			RethrowNestingBound(c.p)
		}()
		if raised != c.want {
			t.Errorf("RethrowNestingBound(%v) raised = %v, want %v", c.p, raised, c.want)
		}
	}
}
