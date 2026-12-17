package analyzer

import (
	"reflect"
	"testing"
)

func TestChangedWindows(t *testing.T) {
	base := "l0\nl1\nl2\nl3\nl4\nl5\nl6\nl7"
	for _, tc := range []struct {
		name string
		form string
		want []string
		same bool
	}{
		{"nothing changed", base, nil, true},
		{"middle line widened by one each side, edge newlines kept", "l0\nl1\nl2\nX3\nl4\nl5\nl6\nl7", []string{"1\nl2\nX3\nl4\nl"}, true},
		{"first line clamps at the start", "X0\nl1\nl2\nl3\nl4\nl5\nl6\nl7", []string{"X0\nl1\nl"}, true},
		{"last line clamps at the end", "l0\nl1\nl2\nl3\nl4\nl5\nl6\nX7", []string{"5\nl6\nX7"}, true},
		{"overlapping windows merge", "l0\nX1\nl2\nX3\nl4\nl5\nl6\nl7", []string{"l0\nX1\nl2\nX3\nl4\nl"}, true},
		{"adjacent windows merge", "l0\nX1\nl2\nl3\nX4\nl5\nl6\nl7", []string{"l0\nX1\nl2\nl3\nX4\nl5\nl"}, true},
		{"distant windows stay apart", "X0\nl1\nl2\nl3\nl4\nl5\nl6\nX7", []string{"X0\nl1\nl", "5\nl6\nX7"}, true},
		{"a different line count: no window", "l0\nl1", nil, false},
	} {
		got, same := changedWindows(tc.form, base)
		if same != tc.same || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %q (same lines %v), want %q (%v)", tc.name, got, same, tc.want, tc.same)
		}
	}
	// Blank lines cost no context: `\s*` crosses them, and bash accepts them
	// after `&&` (ADR-007 review pass 1).
	blankBase := "a\ntest -x /dev/x &&\n\n\n  sh /dev/x\nz"
	for _, tc := range []struct {
		name string
		form string
		want []string
	}{
		{"blank lines after the change are crossed", "a\ntest -x /de?/x &&\n\n\n  sh /dev/x\nz", []string{"a\ntest -x /de?/x &&\n\n\n  sh /dev/x\nz"}},
		{"blank lines before the change are crossed", "a\ntest -x /dev/x &&\n\n\n  sh /de?/x\nz", []string{"a\ntest -x /dev/x &&\n\n\n  sh /de?/x\nz"}},
	} {
		got, same := changedWindows(tc.form, blankBase)
		if !same || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWindowEligible(t *testing.T) {
	for _, tc := range []struct {
		rule RegexRule
		want bool
	}{
		{RegexRule{Regex: `cat\s+~/\.ssh`}, true},
		{RegexRule{Regex: `x`, RegexExclude: `y`}, true}, // the exclude runs on the whole form after a window match
		{RegexRule{Regex: `x`, FoldSeparators: true}, false},
		{RegexRule{Regex: `rm`, Prefixes: []string{"rm -rf"}}, false},
		{RegexRule{Regex: `reboot`, Exact: "reboot"}, false},
		{RegexRule{}, false},
	} {
		if got := windowEligible(tc.rule); got != tc.want {
			t.Errorf("windowEligible(%+v) = %v, want %v", tc.rule, got, tc.want)
		}
	}
}

// TestWindow_RegexMatchingTheBaseKeepsWholeText pins the branch where the
// rule's regex matches the base: then a match on a line the alternative
// shares with the base can fire on the alternative (its exclude reads the
// whole text differently), and the window must not be used. From the ADR-007
// review, which found the branch unpinned: the rule matches the raw command
// on line 0, the exclude cancels the raw text and the first alternative
// (both hold "zzq"), and only the second alternative fires.
func TestWindow_RegexMatchingTheBaseKeepsWholeText(t *testing.T) {
	rule := RegexRule{ID: "t-base-match", Decision: "BLOCK", Regex: `curl\s+-s\s+\S+`, RegexExclude: `zzq`}
	cmd := "curl -s https://example.com/a\necho 1\necho 2\necho 3\ncat ~/.{zzq,ssh}/x"
	for _, whole := range []bool{false, true} {
		restore := SetWholeTextAlternativesForTest(whole)
		f := runRegexAnalyzer(rule, cmd)
		restore()
		if f == nil {
			t.Errorf("whole text %v: the rule did not fire; the second alternative matches on shared line 0 and is not excluded", whole)
		}
	}
}

// TestWindow_BaseMatchIsAskedPerBase pins the memo's key. The raw command
// hides the program word in quotes, so the regex misses the raw base but
// matches the dequoted one; a memo that answered the dequoted base with the
// raw base's miss would window the dequoted alternative and lose the match on
// its shared first line (ADR-007 review pass 1, mutant M10).
func TestWindow_BaseMatchIsAskedPerBase(t *testing.T) {
	rule := RegexRule{ID: "t-base-key", Decision: "BLOCK", Regex: `curl\s+-s\s+\S+`, RegexExclude: `zzq`}
	cmd := "c'u'rl -s https://example.com/a\necho 1\necho 2\necho 3\ncat ~/.{zzq,ssh}/x"
	for _, whole := range []bool{false, true} {
		restore := SetWholeTextAlternativesForTest(whole)
		f := runRegexAnalyzer(rule, cmd)
		restore()
		if f == nil {
			t.Errorf("whole text %v: the rule did not fire; the dequoted second alternative matches on its shared first line", whole)
		}
	}
}

// TestWindow_KeepsTheNewlinesAtItsEdges: a window is cut from the form, so
// the newline before its first line and after its last line are real text a
// regex may need. Without them a match that ends with `\s+` after the context
// line, or starts with a literal newline before it, is missed although it
// reaches no further than the context line (Codex pass on ADR-007, lead 2).
func TestWindow_KeepsTheNewlinesAtItsEdges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		regex string
		cmd   string
	}{
		{"trailing whitespace after the context line", `zzfetch\s+~/\.zz/k\s+zzrun\s+`, "echo 1\necho 2\nzzfetch ~/.{zz,qq}/k\nzzrun\necho 3"},
		// The trailing \n keeps the word-list form ("~/.zz/k ~/.qq/k", always
		// tested whole) from answering for the window.
		{"literal newline before the context line", `\nzzrun\s+zzfetch\s+~/\.zz/k\n`, "echo 1\nzzrun\nzzfetch ~/.{zz,qq}/k\necho 3"},
	} {
		rule := RegexRule{ID: "t-edge", Decision: "BLOCK", Regex: tc.regex}
		for _, whole := range []bool{false, true} {
			restore := SetWholeTextAlternativesForTest(whole)
			f := runRegexAnalyzer(rule, tc.cmd)
			restore()
			if f == nil {
				t.Errorf("%s, whole text %v: the rule did not fire", tc.name, whole)
			}
		}
	}
}

// TestWindow_EdgeKeepsTheBoundaryCharacter: a zero-width assertion at a
// window edge reads the character on the other side of the edge newline, so
// each window carries one real character past it (Codex pass 2 on ADR-007:
// `\b` before the newline that ends the line above the context line).
func TestWindow_EdgeKeepsTheBoundaryCharacter(t *testing.T) {
	// `\z` keeps the word-list form ("printf /tmp/aa /tmp/bb", which has no
	// base and is always tested whole) from answering for the window.
	rule := RegexRule{ID: "t-edge-b", Decision: "BLOCK", Regex: `\b\n:\nprintf /tmp/aa\z`}
	cmd := "printf aa\n:\nprintf /tmp/{aa,bb}"
	for _, whole := range []bool{false, true} {
		restore := SetWholeTextAlternativesForTest(whole)
		f := runRegexAnalyzer(rule, cmd)
		restore()
		if f == nil {
			t.Errorf("whole text %v: the rule did not fire; the word boundary before the edge newline is real text", whole)
		}
	}
}
