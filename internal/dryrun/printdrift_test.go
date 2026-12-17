package dryrun

import (
	"os"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// A gated text (eval, trap, source, alias, an unset subscript) reaches the
// interpreter as the printed form of its session.parse result, and the
// interpreter parses that again. Printing is not the identity: the pattern
// charge copies a pattern word into a call's arguments, and a `;`, `&` or
// `|` that was a literal inside `${y#...}` reads back as an operator. The
// charge then became a pipeline or a job, and crashPayload's panic ran on a
// goroutine the interpreter started (Opus pass 2, #5364: one request ended
// shield-server). prepare refuses a printed text whose re-parse holds any
// construct startsGoroutine names.

// printDriftPayloads carry the panicking statement out of a pattern word,
// as a pipeline's left stage and as a background job.
func printDriftPayloads() map[string]string {
	crash := strings.TrimSuffix(strings.TrimPrefix(crashPayload, "{ "), "; } | :")
	return map[string]string{
		"left stage": "y=1; z=${y#x;" + crash + "|:}",
		"job":        "y=1; z=${y#x&" + crash + "&}; wait",
	}
}

func TestPrepare_RefusesAPrintThatStartsAGoroutine(t *testing.T) {
	s := &session{pipeBase: pipePrefix + "test-"}
	for name, p := range printDriftPayloads() {
		if _, _, why, ok := s.prepare(p); !ok || why != "goroutine construct" {
			t.Errorf("%s: prepare gave why=%q ok=%v; want the goroutine-construct refusal", name, why, ok)
		}
		// The same text as a command runs from its AST, which holds no
		// such construct, so parse accepts it.
		if _, why := s.parse(p); why != "" {
			t.Errorf("%s: parse refused the command itself: %q", name, why)
		}
	}
	// Control: a pattern word that prints back as itself is accepted.
	if _, _, why, ok := s.prepare("y=1; z=${y#x}"); !ok || why != "" {
		t.Errorf("benign pattern: prepare gave why=%q ok=%v", why, ok)
	}
}

func TestStartsGoroutine(t *testing.T) {
	for _, c := range []struct {
		src  string
		want bool
	}{
		{"a | b", true},
		{"a |& b", true},
		{"a &", true},
		{"x=$(a | b)", true},
		{"f() { a & }", true},
		{"coproc a", true},
		{"cat <(a)", true},
		{"a; b && c || d", false},
		{"( a ); { b; }", false},
		{"echo '|' \"&\" \\|", false},
		{"x=$(a; b)", false},
	} {
		f, err := syntax.NewParser().Parse(strings.NewReader(c.src), "")
		if err != nil {
			t.Fatalf("%q: %v", c.src, err)
		}
		if got := startsGoroutine(f); got != c.want {
			t.Errorf("startsGoroutine(%q) = %v, want %v", c.src, got, c.want)
		}
	}
	// What serialize leaves has none.
	s := &session{pipeBase: pipePrefix + "test-"}
	for _, src := range []string{"a | b | c", "a |& b", "{ a | b; } &", "x=$(a | b) &", "f() { a | b & }; f"} {
		if _, why := s.parse(src); why != "" {
			t.Errorf("parse(%q) refused: %q", src, why)
		}
	}
}

// TestParseSites_PrintDriftNeverReachesAnInterpreterGoroutine pushes each
// printDriftPayloads through every parse-site shape in a child process:
// the process survives and the run stops.
func TestParseSites_PrintDriftNeverReachesAnInterpreterGoroutine(t *testing.T) {
	if os.Getenv("DRYRUN_CHILD") != "" {
		t.Skip("child")
	}
	n := 0
	for pname, p := range printDriftPayloads() {
		for name, cmd := range parseSiteShapes(p) {
			n++
			out, survived := runChild(t, cmd)
			if !survived {
				t.Errorf("%s via %s: the process died: %s", pname, name, firstPanic(out))
				continue
			}
			if childStop(out) == "" {
				switch name {
				case "source /dev/fd/0", "source /proc/self/fd/0", "source a guessed pipe file", "source a file":
				default:
					t.Errorf("%s via %s: the run ended on its own; want a refusal or a recovered panic", pname, name)
				}
			}
		}
	}
	t.Logf("%d shapes", n)
}
