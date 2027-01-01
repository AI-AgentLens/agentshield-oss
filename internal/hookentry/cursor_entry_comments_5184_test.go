package hookentry

import "testing"

// TestCursorHookFile_EntryMustSurviveCursorsParsing (#5184): Cursor reads
// hooks.json as JSON with comments, so the entry has to be a hook in what Cursor
// parses. Each row's expectation is what the loader code of Cursor CLI
// 2026.11.22 does with the file: true only when it would run
// `agentshield hook`.
func TestCursorHookFile_EntryMustSurviveCursorsParsing(t *testing.T) {
	const entry = `{"command": "agentshield hook", "show_output": true}`
	for _, c := range []struct {
		name string
		data string
		want bool
	}{
		{"live entry", `{"version": 1, "hooks": {"beforeShellExecution": [` + entry + `]}}`, true},
		{"live entry, a comment elsewhere", "// managed\n" + `{"version": 1, "hooks": {"beforeShellExecution": [` + entry + `]}}`, true},
		{"entry commented out, line comment", `{"version": 1, "hooks": {"beforeShellExecution": [` + "\n// " + entry + "\n" + `]}}`, false},
		{"entry commented out, block comment", `{"version": 1, "hooks": {"beforeShellExecution": [/* ` + entry + ` */]}}`, false},
		// Text joined by the stripping is not the entry (#5185 review).
		{"a note that becomes the entry text after stripping", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "echo ok"}]}, "note": "agentshield /**/hook"}`, false},
		// An escaped command that Cursor decodes, found through the raw text
		// of a comment: the parsed-text condition accepts the decoded command.
		{"escaped command, plain text in a comment", "// agentshield hook\n" + `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "agentshield \u0068ook"}]}}`, true},
		// Three rows that were residuals until the entry test became
		// structural. Cursor runs the hook in the first and the third.
		{"block comment inside the command string", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "agentshield /**/hook"}]}}`, true},
		{"the entry text in a note, uncommented", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "echo ok"}]}, "note": "agentshield hook"}`, false},
		{"escaped command, plain text in a comment, a number past float64", "// agentshield hook\n" + `{"version": 1, "n": 1e999, "hooks": {"beforeShellExecution": [{"command": "agentshield \u0068ook"}]}}`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := CursorHookFile.hasOn("darwin", anyProgram, []byte(c.data)); got != c.want {
				t.Errorf("hasOn(darwin) = %v, want %v", got, c.want)
			}
		})
	}
}

// On Windows the entry is `C:\...\agentshield.exe hook`, which the substring
// never matches, so the structural test decides. It reads the text Cursor
// parses too: a commented file with a live entry is found (it was reported
// missing, because the raw text is not JSON), and a commented-out entry is not.
func TestCursorHookFile_WindowsEntryAfterComments(t *testing.T) {
	const winEntry = `{"command": "C:\\Tools\\agentshield.exe hook", "show_output": true}`
	for _, c := range []struct {
		name string
		data string
		want bool
	}{
		{"live entry", `{"version": 1, "hooks": {"beforeShellExecution": [` + winEntry + `]}}`, true},
		{"live entry under a comment line", "// managed\n" + `{"version": 1, "hooks": {"beforeShellExecution": [` + winEntry + `]}}`, true},
		{"entry commented out", `{"version": 1, "hooks": {"beforeShellExecution": [/* ` + winEntry + ` */]}}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := CursorHookFile.hasOn("windows", anyProgram, []byte(c.data)); got != c.want {
				t.Errorf("hasOn(windows) = %v, want %v", got, c.want)
			}
		})
	}
}

// Only Cursor's file is read with comments. The other harnesses keep the
// raw-text test exactly as it was: the same commented-out text still counts
// for them, as on main.
func TestOtherHookFilesStillReadRawText(t *testing.T) {
	data := []byte(`{"hooks": {"x": [` + "\n// " + `{"command": "agentshield hook"}` + "\n" + `]}}`)
	for name, f := range map[string]HookFile{
		"windsurf":    WindsurfHookFile,
		"gemini-cli":  GeminiCLIHookFile,
		"codex":       CodexHookFile,
		"copilot-cli": CopilotCLIHookFile,
	} {
		if f.Comments {
			t.Errorf("%s: Comments is set; only Cursor reads its hook file with comments", name)
		}
		if !f.hasOn("darwin", anyProgram, data) {
			t.Errorf("%s: the raw-text entry test changed", name)
		}
	}
	if CursorHookFile.hasOn("darwin", anyProgram, data) {
		t.Error("cursor: a commented-out entry counted")
	}
}
