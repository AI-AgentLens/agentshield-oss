package cli

import "testing"

// TestPowerShellLane_SwitchOffCommand (ADR-068, decision 10): AgentShield's own
// switch-off command, from the PowerShell tool. A program path the lane can read
// is stopped. One that PowerShell computes from a variable is recorded, an
// accepted gap: the lane notes a dynamic name and resolves none (ADR-001). When
// that changes, the recorded rows here become stops.
func TestPowerShellLane_SwitchOffCommand(t *testing.T) {
	const folder = `\Programs\AgentShield\`
	exe, off := "agent"+"shield.exe", " pa"+"use"
	for _, c := range []struct {
		name, cmd string
		exit      int
	}{
		{"by name", exe + off, 2},
		{"by its full path", `& "C:\Users\alice\AppData\Local` + folder + exe + `"` + off, 2},
		{"from the home folder", `& ~\AppData\Local` + folder + exe + off, 2},

		{"gap: a variable in the path", `& "$env:LOCALAPPDATA` + folder + exe + `"` + off, 0},
		{"gap: the path is in a variable", `$p = "C:\Users\alice\AppData\Local` + folder + exe + `"; & $p` + off, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
			code, _, stderr := runHookChild(t, home, psCall(t, c.cmd))
			if code != c.exit {
				t.Fatalf("exit %d, want %d. stderr:\n%s", code, c.exit, stderr)
			}
			e := oneEvent(t, configDir)
			if c.exit == 2 && !containsStr(e.TriggeredRules, "ts-block-agentshield-switch-off") {
				t.Errorf("rules %v, want ts-block-agentshield-switch-off", e.TriggeredRules)
			}
			if c.exit == 0 && e.Decision != "AUDIT" {
				t.Errorf("decision %s, want AUDIT", e.Decision)
			}
		})
	}
}
