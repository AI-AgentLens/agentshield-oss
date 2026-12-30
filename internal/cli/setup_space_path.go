package cli

import (
	"fmt"
	"runtime"
	"strings"
)

// setupGOOS is the OS setup writes hooks for. A variable so tests can pin it.
var setupGOOS = runtime.GOOS

// refuseSpacedHookPath stops setup before it writes a hook that cannot start
// (Gary, 2026-11-28, #5083). On Windows the hook is the text `<binPath> hook`,
// and cmd.exe, PowerShell and Git Bash all split it at a space in the path, so
// for a profile such as C:\Users\John Smith nothing would be checked while
// setup said it installed. No one quoting fits every shell a harness may use.
//
// Claude Code is not covered: its exec form passes the path as one argument.
// Neither is Copilot CLI: its Windows command is PowerShell source with the
// path in quotes (hookentry.PowerShellCommand, #5067).
func refuseSpacedHookPath(harness, binPath, hooksPath, rerun string) error {
	if setupGOOS != "windows" || !strings.ContainsAny(binPath, " \t") {
		return nil
	}
	return fmt.Errorf(`nothing was installed: %s cannot start a hook whose path contains a space, and agentshield is at
    %s
  Without the hook, AgentShield would not check anything %s runs.
  To fix it:
    1. Move agentshield.exe to a folder without a space, such as C:\AgentShield
    2. In your user PATH, replace the old folder with that one, then open a new terminal
    3. Run: %s
  If an earlier setup already added the old path to %s, delete that entry`,
		harness, binPath, harness, rerun, hooksPath)
}
