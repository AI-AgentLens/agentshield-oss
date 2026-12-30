package analyzer

import "testing"

// TestProgramBaseName_NativeWindowsPath: on Windows the parser keeps the
// backslashes of a quoted native path, so the bare name is what follows the
// last of them. Elsewhere a backslash is an escape and is not a separator
// (ADR-033, "The program's name"; review, 2026-12-24).
func TestProgramBaseName_NativeWindowsPath(t *testing.T) {
	for exe, want := range map[string]string{
		`C:\tmp\tool.exe`:        "tool",
		`c:\tmp\tool`:            "tool",
		`\\host\share\tool.exe`:  "tool",
		`C:\tmp/sub\tool.exe`:    "tool",
		`C:/tmp/tool.exe`:        "tool",
		`C:\tmp\`:                `C:\tmp\`,  // a folder, no program
		`tmp\tool.exe`:           `tmp\tool`, // no drive: the backslash is an escape
		`/usr/bin/a\tool`:        `a\tool`,
		`C:\tmp\tool.exe\$other`: `C:\tmp\tool.exe\$other`, // waits for the runtime view
	} {
		if got := programBaseName(exe, false); got != want {
			t.Errorf("programBaseName(%q) = %q, want %q", exe, got, want)
		}
	}
}
