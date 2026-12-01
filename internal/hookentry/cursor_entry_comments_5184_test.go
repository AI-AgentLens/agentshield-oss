package hookentry

import "testing"

// TestCursorHookFile_EntryMustSurviveCursorsParsing (#5184): Cursor reads
// hooks.json as JSON with comments, so the entry has to be in the raw text and
// still be there in what Cursor parses. Each row's expectation is what the
// loader code of Cursor CLI 2026.11.22 does with the file: true only when it
// would run `agentshield hook`, except the two rows marked as residuals.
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
		// Residuals, same answers as before #5184 (the raw text decides):
		// Cursor runs the hook in the first and not in the second.
		{"residual: block comment inside the command string", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "agentshield /**/hook"}]}}`, false},
		{"residual: the entry text in a note, uncommented", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "echo ok"}]}, "note": "agentshield hook"}`, true},
		// Residual found by pass 2 of the #5185 review, pinned, not accepted
		// yet (Gary decides). Cursor runs the hook from this file: JSON.parse
		// reads 1e999 as Infinity and decodes the escaped command. Go's JSON
		// reader refuses the out-of-range number, so the decoded-command
		// branch of entrySurvivesParsing finds nothing, and the plain text
		// sits only in the comment. Before #5184 this file passed, through the
		// comment. It takes all three at once: an escaped command, the entry
		// text in a comment, and a number float64 cannot hold. The reviewer's
		// tested fix is to decode with UseNumber.
		{"residual: escaped command, plain text in a comment, a number past float64", "// agentshield hook\n" + `{"version": 1, "n": 1e999, "hooks": {"beforeShellExecution": [{"command": "agentshield \u0068ook"}]}}`, false},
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
