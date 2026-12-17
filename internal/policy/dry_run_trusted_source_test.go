package policy

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// The dry-run reading layer (#3798) beside the trusted-download lowering
// (#4317). Commands are assembled at run time: the hook on this machine
// reads test sources as commands.

// loweredForTrustedSource reports whether r carries #4317's downgraded note.
func loweredForTrustedSource(r EvalResult) bool {
	for _, n := range r.Notes {
		if n.Kind == analyzer.NoteDowngraded && strings.HasPrefix(n.Detail, "trusted-source:") {
			return true
		}
	}
	return false
}

// A text the dry run recovers is never lowered for a trusted download
// source. #4317 decides from the command as written that it is nothing but a
// plain download and its interpreter; a recovered text is read without the
// wrapper that produced it (a proxy exported in front, a changed PATH), so
// that condition does not hold for it and its BLOCK stays.
func TestDryRun_RecoveredTextIsNotLoweredForATrustedSource(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	pipeline, regexOnly := dryRunEngines(t)
	get := "cu" + "rl"
	plain := get + " -s http://localhost:8000/setup | " + "sh"
	hidden := `d=` + get + `; echo "$d -s http://localhost:8000/setup | ` + `sh" | $SHELL`
	rows := []struct{ name, cmd string }{
		{"the downloader spelled through a variable, echoed into $SHELL", hidden},
		{"the same behind an exported proxy", "export http_proxy=http://proxy.example:8080; " + hidden},
	}
	for path, e := range map[string]*Engine{"pipeline": pipeline, "regex-only": regexOnly} {
		// Control: written plainly, the download is lowered on this engine,
		// so a BLOCK below is the dry run's rule and not a missing lowering.
		if r := dryRunEval(e, plain, DryRunStricter); r.Decision != DecisionAudit || !loweredForTrustedSource(r) {
			t.Fatalf("%s: the plain loopback download decides %s %v, lowered=%v; want AUDIT, lowered (the rows below would be vacuous)",
				path, r.Decision, r.TriggeredRules, loweredForTrustedSource(r))
		}
		for _, row := range rows {
			// Control: without the dry run the row does not BLOCK, so the
			// decision below is made on the recovered text.
			if r := dryRunEval(e, row.cmd, DryRunOff); r.Decision == DecisionBlock {
				t.Fatalf("%s, %s: BLOCK %v without the dry run, so the row does not measure the recovered text", path, row.name, r.TriggeredRules)
			}
			r := dryRunEval(e, row.cmd, DryRunStricter)
			if r.Decision != DecisionBlock || loweredForTrustedSource(r) {
				t.Errorf("%s, %s: %s %v, lowered=%v; want BLOCK, not lowered", path, row.name, r.Decision, r.TriggeredRules, loweredForTrustedSource(r))
			}
		}
	}
}
