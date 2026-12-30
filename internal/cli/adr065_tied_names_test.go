package cli

import (
	"runtime"
	"slices"
	"testing"
)

// TestADR065_TiedReadingsNameBothRules: when two readings of one call decide
// AUDIT, the event names the rules of both, the kept reading's first, each with
// its reason and node (ADR-065, #5633). The rules are adr034TiePolicy's, two
// made-up programs. The last rows are the control: a call one reading decides,
// or two that name the same rule, has the record it always had.
func TestADR065_TiedReadingsNameBothRules(t *testing.T) {
	const inner, outer = "zz-inner", "zz-outer"
	for _, c := range []struct {
		name, tool, cmd string
		rules           []string
		dryRun          bool // the name comes from the dry run, and so does a note
	}{
		{"Monitor: only a further reading names the rule", "Monitor", "ZZINNER --go", []string{inner}, false},
		{"Monitor: the dry run names it", "Monitor", `ksh -c 'zz\inner --go'`, []string{inner}, true},
		{"PowerShell: a program beside a recorded cmdlet", "PowerShell", "Clear-History; zzinner --go",
			[]string{"ps-audit-clear-history", inner}, false},
		{"PowerShell: a program inside an encoded command", "PowerShell", psEncoded("zzinner --go"),
			[]string{"ps-audit-encoded-command", inner}, false},
		{"PowerShell: a bash text and a program", "PowerShell", `bash -c "zzouter --go"; zzinner --go`, []string{outer, inner}, false},

		{"control: Bash, one lane", "Bash", "zzouter --go", []string{outer}, false},
		{"control: Monitor, one lane names it", "Monitor", "zzouter --go", []string{outer}, false},
		{"control: PowerShell, one program", "PowerShell", "zzouter --go", []string{outer}, false},
		{"control: Monitor, no rule", "Monitor", "zzother --go", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.dryRun && runtime.GOOS == "windows" {
				t.Skip("the dry run does not run on Windows (#5364)")
			}
			input := routingCmd(c.cmd)
			if c.tool == "Monitor" {
				input = monitorInput(c.cmd)
			}
			home, configDir := newFailSafeHome(t, false, adr034TiePolicy)
			code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", c.tool, input, nil))
			events := routingEvents(t, configDir)
			if code != 0 || len(events) != 1 {
				t.Fatalf("exit %d, %d events (stderr %s); want exit 0 and one event", code, len(events), stderr)
			}
			e := events[0]
			if e.Decision != "AUDIT" || !slices.Equal(e.TriggeredRules, c.rules) {
				t.Errorf("%s %v; want AUDIT %v", e.Decision, e.TriggeredRules, c.rules)
			}
			if len(e.Taxonomy) != len(c.rules) {
				t.Errorf("nodes %v; want one for each of %v", e.Taxonomy, c.rules)
			}
			for _, r := range []string{inner, outer} {
				if slices.Contains(e.Taxonomy, "zz/"+r) != slices.Contains(c.rules, r) {
					t.Errorf("nodes %v do not match the rules %v", e.Taxonomy, c.rules)
				}
			}
			noted := false
			for _, n := range e.Notes {
				noted = noted || n.Kind == "dry_run"
			}
			if noted != c.dryRun {
				t.Errorf("dry_run note %v, want %v (%+v)", noted, c.dryRun, e.Notes)
			}
		})
	}
}
