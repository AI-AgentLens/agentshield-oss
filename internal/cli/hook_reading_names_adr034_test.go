package cli

import (
	"runtime"
	"slices"
	"strings"
	"testing"
)

// ADR-034's two regression rows. A change to the reading layers' AUDIT tie rule
// (PR #5519, c22f1a52, taken out in 699fbe57) let a reading's rule onto a
// record that named none, whichever reading it was. The program-word reading
// (#5379) lowers `Set-Location` to `set-location`, and sec-audit-env-dump was
// the bare prefix `set` until ADR-042, so on Copilot's PowerShell row:
//
//   - a change of directory was recorded as an environment dump;
//   - a Defender exclusion was too, and because the shell lane then named a
//     rule, route.Combine's AUDIT tie rule no longer moved the record to the
//     PowerShell lane, whose rule is the right one.
//
// Neither had a committed test. ADR-043 lets every reading add its names, so
// the first is now up to the shipped rules (this test), and the second to
// RulesBeforeRecovered (the next one).
func TestReadingNames_PowerShellReceiptsStayRight_ADR034(t *testing.T) {
	testPowerShellReceipts(t, failSafePolicyGood, []powerShellReceipt{
		{"a change of directory names no rule", `Set-Location C:\proj`, nil, "", ""},
		{"a variable names no rule", `Set-Variable -Name n -Value 1`, nil, "", ""},
		defenderExclusionReceipt,
	})
}

// The same receipts with a rule as wide as sec-audit-env-dump was. The two calls
// no rule describes get its name, as a respelling's name is added to any record
// (ADR-043). The third must not change at all: the added name is on the shell
// lane's record and does not answer for it, so the receipt is still the
// PowerShell lane's, with its own rule and node alone. The control is the
// lower-case spelling, which the wide rule reads as written.
func TestReadingNames_AWideRuleTakesNoReceipt_ADR043(t *testing.T) {
	const wide = "zz-bare-prefix"
	home, configDir := newFailSafeHome(t, false, adr034WidePolicy)
	runHookChild(t, home, copilotNativePayload(t, "adr034", "powershell", shellArgs(`set-location C:\proj`)))
	if events := routingEvents(t, configDir); len(events) != 1 || !slices.Contains(events[0].TriggeredRules, wide) {
		t.Fatalf("control: the lower-case spelling is recorded as %+v, without %s; the rows test nothing", events, wide)
	}
	testPowerShellReceipts(t, adr034WidePolicy, []powerShellReceipt{
		{"a change of directory", `Set-Location C:\proj`, []string{wide}, "zz/zz-bare-prefix", "kept=posix"},
		{"a variable", `Set-Variable -Name n -Value 1`, []string{wide}, "zz/zz-bare-prefix", "kept=posix"},
		defenderExclusionReceipt,
	})
}

// adr034WidePolicy carries a rule on the bare prefix `set`.
const adr034WidePolicy = `version: "0.1"
defaults:
  decision: "AUDIT"
rules:
  - id: zz-bare-prefix
    taxonomy: zz/zz-bare-prefix
    match:
      command_prefix: [set]
    decision: AUDIT
    reason: a rule as wide as the next careless prefix
`

// powerShellReceipt is a PowerShell call and exactly what its receipt names.
type powerShellReceipt struct {
	name, cmd string
	rules     []string
	node      string
	kept      string // the lane_readings note's kept lane, when it matters
}

var defenderExclusionReceipt = powerShellReceipt{"a Defender exclusion names its own rule alone",
	"Set-MpPreference -Exclusion" + `Path C:\build`, []string{"ps-audit-defender-exclusion"},
	"persistence-evasion/defense-evasion/local-security-monitor-suppression", "kept=powershell"}

// testPowerShellReceipts checks the receipts of PowerShell calls under
// userPolicy.
func testPowerShellReceipts(t *testing.T, userPolicy string, rows []powerShellReceipt) {
	t.Helper()
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, false, userPolicy)
			code, _, stderr := runHookChild(t, home, copilotNativePayload(t, "adr034", "powershell", shellArgs(c.cmd)))
			events := routingEvents(t, configDir)
			if code != 0 || len(events) != 1 {
				t.Fatalf("exit %d, %d events (stderr %s); want exit 0 and one event", code, len(events), stderr)
			}
			e := events[0]
			if e.Decision != "AUDIT" || len(e.TriggeredRules) != len(c.rules) || (len(c.rules) > 0 && !slices.Equal(e.TriggeredRules, c.rules)) {
				t.Errorf("%s %v; want AUDIT %v", e.Decision, e.TriggeredRules, c.rules)
			}
			if c.node != "" && !slices.Contains(e.Taxonomy, c.node) {
				t.Errorf("the record carries %v, not %s", e.Taxonomy, c.node)
			}
			if got := laneReadingsDetail(e); !strings.Contains(got, c.kept) {
				t.Errorf("lane_readings %q, want %s", got, c.kept)
			}
		})
	}
}

// adr034TiePolicy reads two made-up programs. The rows below splice the inner
// one's name (`zz\inner`), so no lane reads its rule in the command as written
// and the name can only come from the dry run's AUDIT tie.
const adr034TiePolicy = `version: "0.1"
defaults:
  decision: "AUDIT"
rules:
  - id: zz-inner
    taxonomy: zz/zz-inner
    match:
      command_regex: '^zzinner\b'
    decision: AUDIT
    reason: a made-up program
  - id: zz-outer
    taxonomy: zz/zz-outer
    match:
      command_regex: '^zzouter\b'
    decision: AUDIT
    reason: another made-up program
`

// A name the dry run adds on an AUDIT tie (ADR-034) stays on its own record.
// It does not answer for that record when route.Combine asks which of several
// names a rule. With the first version of ADR-034 it did: a Defender exclusion
// beside a wrapped command was recorded under the wrapped command's rule
// alone, where main records the PowerShell lane's rule (Opus pass 1).
//
// So where another lane names a rule of its own, its record is the receipt and
// its rule leads. Since ADR-065 the wrapped command's rule follows it: the
// PowerShell lane reads that command too, through its bridge.
func TestReadingNames_AnAddedNameDoesNotTakeAnotherRecord_ADR034(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364)")
	}
	const (
		psRule  = "ps-audit-defender-exclusion"
		wrapped = `ksh -c 'zz\inner --go'`
		plain   = "zzouter --go"
	)
	exclusion := "Set-MpPreference -Exclusion" + `Path C:\build`
	// Copilot's native powershell tool is read by the POSIX and PowerShell
	// lanes. Claude Code's PowerShell tool has no POSIX lane: its PowerShell
	// lane reads each native command through the bridge and combines them.
	twoLanes := func(cmd string) string { return copilotNativePayload(t, "adr034", "powershell", shellArgs(cmd)) }
	bridge := func(cmd string) string { return claudeShaped(t, "PreToolUse", "PowerShell", routingCmd(cmd), nil) }
	for _, c := range []struct {
		name    string
		payload func(string) string
		cmd     string
		rules   []string
		kept    string
	}{
		{"two lanes, the PowerShell rule first", twoLanes, exclusion + "; " + wrapped, []string{psRule, "zz-inner"}, "kept=powershell"},
		{"two lanes, the wrapped command first", twoLanes, wrapped + "; " + exclusion, []string{psRule, "zz-inner"}, "kept=powershell"},
		{"two lanes, the wrapped command alone", twoLanes, wrapped, []string{"zz-inner"}, "kept=posix"},
		// The bridge reads a call's native commands as one text, so this is
		// the tie inside one record: main's rule stays first.
		{"native commands, the wrapped one first", bridge, wrapped + "; " + plain, []string{"zz-outer", "zz-inner"}, "kept=powershell"},
		{"native commands, the wrapped one last", bridge, plain + "; " + wrapped, []string{"zz-outer", "zz-inner"}, "kept=powershell"},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, false, adr034TiePolicy)
			code, _, stderr := runHookChild(t, home, c.payload(c.cmd))
			events := routingEvents(t, configDir)
			if code != 0 || len(events) != 1 {
				t.Fatalf("exit %d, %d events (stderr %s); want exit 0 and one event", code, len(events), stderr)
			}
			e := events[0]
			if e.Decision != "AUDIT" || !slices.Equal(e.TriggeredRules, c.rules) {
				t.Errorf("%s %v; want AUDIT %v", e.Decision, e.TriggeredRules, c.rules)
			}
			if got := laneReadingsDetail(e); !strings.Contains(got, c.kept) {
				t.Errorf("lane_readings %q, want %s", got, c.kept)
			}
		})
	}
}
