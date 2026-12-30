package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// #5351: a here-string, or a heredoc word, on an earlier statement hid every
// later path from the built-in protected-path check. The normalizer does not
// parse a text holding a heredoc marker, and its tokenizer read everything
// after the marker as heredoc data. These rows go through the call the hook,
// `check` and shield-server make (lc5340Hook: the command's own normalized
// paths). The corpus sweep is in internal/assembly
// (heredoc_code_corpus_5351_test.go).

func hc5351Engine(t *testing.T) *Engine {
	t.Helper()
	engine, err := NewEngineWithAnalyzers(DefaultPolicy(), 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	return engine
}

// The issue's table, and the marker-line shapes of its fix direction: each
// row decides as the copy alone.
func TestHeredocMarkerKeepsLaterPaths_5351(t *testing.T) {
	engine := hc5351Engine(t)
	key := "~/." + "ssh/zz" + "file"
	m := "<" + "<"
	for _, row := range []string{"cp " + key + " /tmp/zzx", "zzcopy " + key} {
		want := lc5340Hook(engine, row, "/tmp")
		if want.Decision != DecisionBlock || !slices.Contains(want.TriggeredRules, ProtectedPathRuleID) {
			t.Fatalf("control %q decided %v %v; want a protected-path BLOCK", row, want.Decision, want.TriggeredRules)
		}
		for _, c := range []struct{ name, cmd string }{
			{"a harmless statement first (main already)", "echo a; " + row},
			{"here-string, ;", "cat " + m + "< x; " + row},
			{"here-string, &&", "cat " + m + "< x && " + row},
			{"here-string, ||", "cat " + m + "< x || " + row},
			{"here-string, |", "cat " + m + "< x | " + row},
			{"here-string glued to its word", "cat " + m + "<x; " + row},
			{"here-string, quoted word with spaces", "cat " + m + "< 'a b c'; " + row},
			{"heredoc, the row after it on the marker line", "cat " + m + "EOF; " + row + "\nhello\nEOF"},
			{"quoted end word, the row on the marker line", "cat " + m + "'EOF' && " + row + "\nhello\nEOF"},
			{"<<- end word, the row on the marker line", "cat " + m + "-EOF; " + row + "\n\thello\n\tEOF"},
			{"a real heredoc, then the row on the next line (main already)", "cat " + m + "EOF\nhello\nEOF\n" + row},
			{"<<- with a tab-indented end word, then the row", "cat " + m + "-EOF\n\thello\n\tEOF\n" + row},
			{"a quoted end word, then the row", "cat " + m + "'EOF'\nhello\nEOF\n" + row},
			{"the row first, the here-string after (main already)", row + "; cat " + m + "< x"},
		} {
			lc5340Same(t, c.name+": "+c.cmd, lc5340Hook(engine, c.cmd, "/tmp"), want)
		}
	}
}

// What stays heredoc or here-string data is not read as a path, exactly as on
// main: no protected-path rule, and no path under the folder in the
// normalized list.
func TestHeredocDataStaysData_5351(t *testing.T) {
	engine := hc5351Engine(t)
	key := "~/." + "ssh/zz" + "file"
	m := "<" + "<"
	for _, c := range []struct{ name, cmd string }{
		{"a heredoc body naming the file, then a harmless command", "cat " + m + "EOF\nsee " + key + "\nEOF\necho ok"},
		{"the same with a quoted end word", "cat " + m + "'EOF'\nsee " + key + "\nEOF\necho ok"},
		{"the same with <<-", "cat " + m + "-EOF\n\tsee " + key + "\n\tEOF\necho ok"},
		{"the body behind a statement on the marker line", "cat " + m + "EOF; echo ok\nsee " + key + "\nEOF"},
		{"a body with no end line", "cat " + m + "EOF\nsee " + key},
		{"a heredoc word with no end line: later lines are data", "echo a " + m + "b; echo ok\nsee " + key},
		{"a here-string whose word is the file", "cat " + m + "< " + key},
		{"the same, then a harmless command", "cat " + m + "< " + key + "; echo ok"},
		{"the same, quoted", "cat " + m + "< \"" + key + "\"; echo ok"},
		{"a heredoc a shell reads: its body stays out of the path list", "bash " + m + "EOF\ncp " + key + " /tmp/zzx\nEOF\necho ok"},
		{"a commit message heredoc", "git commit -m \"$(cat " + m + "'EOF'\nfix: stop reading " + key + "\nEOF\n)\""},
	} {
		n := normalize.NormalizeCommand(c.cmd, "/tmp")
		for _, p := range n.Paths {
			if strings.Contains(p, "/.ssh/") {
				t.Errorf("%s: %q normalized to path %q", c.name, c.cmd, p)
			}
		}
		if strings.HasPrefix(c.cmd, "bash ") {
			continue // the shell runs the body: other layers judge it, the path list does not
		}
		if got := lc5340Hook(engine, c.cmd, "/tmp"); slices.Contains(got.TriggeredRules, ProtectedPathRuleID) {
			t.Errorf("%s: %q decided %v %v; data must not reach the path check", c.name, c.cmd, got.Decision, got.TriggeredRules)
		}
	}
}

// Accepted gap: a heredoc whose end line never comes. Bash reads the rest of
// the text as the document and still runs the statements after the marker on
// its line, so the copy below runs. The text does not parse, and the new
// reading adds nothing for a text that does not parse: the designated-consumer
// downgrade parses the command itself, so reading the copy's paths here would
// make `echo a <<b; ssh -i <key> host` BLOCK where the ssh alone records AUDIT
// (a raise past the row's own decision). Closing it needs that downgrade to
// read the same repaired tree, a change on a path that lowers decisions. This
// pins main's decision, so closing the gap has to be deliberate.
func TestHeredocNoEndLine_AcceptedGap_5351(t *testing.T) {
	engine := hc5351Engine(t)
	key := "~/." + "ssh/zz" + "file"
	m := "<" + "<"
	for _, cmd := range []string{
		"echo a " + m + "b; cp " + key + " /tmp/zzx",
		"echo a " + m + " b; zzcopy " + key,
	} {
		got := lc5340Hook(engine, cmd, "/tmp")
		if got.Decision != DecisionAudit || slices.Contains(got.TriggeredRules, ProtectedPathRuleID) {
			t.Errorf("%q decided %v %v; the pinned gap is AUDIT with no protected-path. If this now BLOCKs, check that the designated-consumer downgrade reads the same tree, then move the row to TestHeredocMarkerKeepsLaterPaths_5351", cmd, got.Decision, got.TriggeredRules)
		}
	}
}
