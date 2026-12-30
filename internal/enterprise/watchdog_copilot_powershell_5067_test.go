package enterprise

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/hookentry"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// The watchdog on the "powershell" command setup copilot-cli writes on
// Windows (#5067): healthy there while its binary exists, and reported when
// the binary is gone or the command is no longer the one Copilot CLI runs.
// Off Windows setup never writes this form and Copilot CLI would run it in
// pwsh; the check there is main's substring, which it does not hold. The
// Windows answers are pinned for every OS in hookentry's
// TestCopilotHookFile_PowerShellKey; here they run on Windows only.
func TestWatchdog_CopilotPowerShellCommand_5067(t *testing.T) {
	home := t.TempDir()
	testhome.Set(t, home)
	configDir := filepath.Join(home, ".agentshield")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := installBinary(t, home)
	ours := hookentry.PowerShellCommand(bin)
	passes := func(powershell string) bool {
		writeHookFiles(t, home, "lint", map[string]interface{}{"powershell": powershell})
		return hookChecks(t, configDir)["hook-copilot-cli"].Passed
	}
	onWindows := runtime.GOOS == "windows"
	if got := passes(ours); got != onWindows {
		t.Errorf("setup's command: passed = %v on %s, want %v", got, runtime.GOOS, onWindows)
	}
	for _, cmd := range []string{"exit 0", "# " + ours, "exit 0; " + ours, ours + "; exit 0"} {
		if passes(cmd) {
			t.Errorf("%q passed; a replaced hook must be reported", cmd)
		}
	}
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	if passes(ours) {
		t.Error("setup's command passed with its binary gone")
	}
}
