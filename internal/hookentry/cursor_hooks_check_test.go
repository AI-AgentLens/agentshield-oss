package hookentry

import (
	"strings"
	"testing"
)

const oursCursor = `{"command": "agentshield hook", "show_output": true}`

// Every row is what the loader code of Cursor CLI 2026.11.22 does with the
// file (#5184). The same code was the oracle for 400,000 generated files.
func TestCursorConfigProblem_EveryHookIsChecked(t *testing.T) {
	file := func(hooks string) string { return `{"version": 1, "hooks": {` + hooks + `}}` }
	shell := func(list string) string { return file(`"beforeShellExecution": [` + list + `]`) }
	with := func(extra string) string { return shell(`{"command": "agentshield hook", ` + extra + `}`) }
	for _, c := range []struct {
		name, data, problem string // problem "" means Cursor loads the file
	}{
		{"an unknown event", file(`"notAnEvent": [], "beforeShellExecution": [` + oursCursor + `]`), "not a hook event"},
		{"Claude Code's spelling of an event", file(`"PreToolUse": []`), "not a hook event"},
		{"an event Cursor knows", file(`"workspaceOpen": [{"command": "x"}]`), ""},
		{"an event that is an object", file(`"stop": {}`), "not a list"},
		{"an event that is null", file(`"stop": null`), "not a list"},
		{"a hook that is text", shell(`"agentshield hook"`), "not an object"},
		{"a hook with no command", shell(oursCursor + `, {}`), `"command" is not a string`},
		{"a hook with an empty command", shell(`{"command": ""}`), ""},
		{"type command", with(`"type": "command"`), ""},
		{"type null is not a missing type", with(`"type": null`), `"type"`},
		{"an unknown type", with(`"type": "shell"`), `"type"`},
		{"a prompt hook", shell(`{"type": "prompt", "prompt": "ok?"}`), ""},
		{"a prompt hook with a blank prompt", shell(`{"type": "prompt", "prompt": " \ufeff"}`), `"prompt"`},
		{"a prompt hook with a blank model", shell(`{"type": "prompt", "prompt": "x", "model": ""}`), `"model"`},
		{"a command hook's model is not read", with(`"model": 5`), ""},
		{"a matcher that is a number", with(`"matcher": 5`), `"matcher" is not a string`},
		{"a matcher that does not compile", with(`"matcher": "("`), "regular expression"},
		{"the matcher * is not compiled", with(`"matcher": "*"`), ""},
		{"a matcher only JavaScript compiles", with(`"matcher": "^(?!git)"`), ""},
		{"timeout 5", with(`"timeout": 5`), ""},
		{"timeout past float64", with(`"timeout": 1e999`), ""},
		{"timeout as text", with(`"timeout": "5"`), `"timeout"`},
		{"timeout 0", with(`"timeout": 0`), `"timeout"`},
		{"timeout null", with(`"timeout": null`), `"timeout"`},
		{"loop_limit null", with(`"loop_limit": null`), ""},
		{"loop_limit 1.5", with(`"loop_limit": 1.5`), `"loop_limit"`},
		{"loop_limit past float64", with(`"loop_limit": 1e999`), `"loop_limit"`},
		{"failClosed as text", with(`"failClosed": "true"`), `"failClosed"`},
		{"failClosed true", with(`"failClosed": true`), ""},
		{"a key Cursor does not read", with(`"note": 5`), ""},
		{"text after the object", shell(oursCursor) + ` {}`, "not a JSON object"},
		{"a version past float64", `{"version": 1e999, "hooks": {}}`, "positive integer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := CursorConfigProblem([]byte(c.data))
			if (got == "") != (c.problem == "") || !strings.Contains(got, c.problem) {
				t.Errorf("CursorConfigProblem = %q, want %q", got, c.problem)
			}
		})
	}
}

// Cursor loads all of these. The entry counts only where Cursor runs it, for
// every command.
func TestCursorHookFile_EntryMustRunForEveryCommand(t *testing.T) {
	file := func(hooks string) string { return `{"version": 1, "hooks": {` + hooks + `}}` }
	with := func(extra string) string {
		return file(`"beforeShellExecution": [{"command": "agentshield hook", ` + extra + `}]`)
	}
	for _, c := range []struct {
		name, data string
		want       bool
	}{
		{"the entry", file(`"beforeShellExecution": [` + oursCursor + `]`), true},
		{"after another tool's hook", file(`"beforeShellExecution": [{"command": "x"}, ` + oursCursor + `]`), true},
		{"under another event", file(`"afterFileEdit": [` + oursCursor + `]`), false},
		{"a later duplicate of the event", file(`"beforeShellExecution": [` + oursCursor + `], "beforeShellExecution": []`), false},
		{"a later duplicate of hooks", `{"version": 1, "hooks": {"beforeShellExecution": [` + oursCursor + `]}, "hooks": {}}`, false},
		{"on a prompt hook", with(`"type": "prompt", "prompt": "ok?"`), false},
		{"type command", with(`"type": "command"`), true},
		{"an empty matcher", with(`"matcher": ""`), true},
		{"the matcher *", with(`"matcher": "*"`), true},
		{"the matcher .*", with(`"matcher": ".*"`), true},
		{"the matcher ^.*", with(`"matcher": "^.*"`), true},
		{"the matcher .+", with(`"matcher": ".+"`), true},
		{"the matcher [\\s\\S]*", with(`"matcher": "[\\s\\S]*"`), true},
		{"^.*$ misses a command of two lines", with(`"matcher": "^.*$"`), false},
		{"^.+ misses a command that starts with a line break", with(`"matcher": "^.+"`), false},
		{"a matcher that leaves commands out", with(`"matcher": "^git"`), false},
		{"the longest timeout Cursor can keep", with(`"timeout": 2147483.647`), true},
		{"a timeout Node turns into 1 ms", with(`"timeout": 2147484`), false},
		{"a timeout past float64", with(`"timeout": 1e999`), false},
		{"that timeout on another tool's hook", file(`"beforeShellExecution": [{"command": "x", "timeout": 1e999}, ` + oursCursor + `]`), true},
		{"a narrow matcher, and a second entry without one", file(`"beforeShellExecution": [{"command": "agentshield hook", "matcher": "^git"}, ` + oursCursor + `]`), true},
		{"in a key Cursor does not run", file(`"beforeShellExecution": [{"command": "x", "statusMessage": "agentshield hook"}]`), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if p := CursorConfigProblem([]byte(c.data)); p != "" {
				t.Fatalf("precondition: Cursor loads this file, but CursorConfigProblem says %q", p)
			}
			for _, goos := range []string{"darwin", "windows"} {
				if got := CursorHookFile.hasOn(goos, noFile, []byte(c.data)); got != c.want {
					t.Errorf("hasOn(%s) = %v, want %v", goos, got, c.want)
				}
			}
		})
	}
}

// --disable sets aside every entry of ours Cursor may run, not only one it
// runs for every command. Another tool's file stays where it is.
func TestCursorHookFile_Removable(t *testing.T) {
	file := func(hooks string) string { return `{"version": 1, "hooks": {` + hooks + `}}` }
	for _, c := range []struct {
		name, data string
		want       bool
	}{
		{"the entry", file(`"beforeShellExecution": [` + oursCursor + `]`), true},
		{"with a narrow matcher", file(`"beforeShellExecution": [{"command": "agentshield hook", "matcher": "^git"}]`), true},
		{"under another event", file(`"afterFileEdit": [` + oursCursor + `]`), true},
		{"in a comment of a file that is not JSON", `{"hooks": {"beforeShellExecution": [{"command": "x"}],}} // agentshield hook`, false},
		{"in a file that is not JSON", `{"hooks": {"beforeShellExecution": [` + oursCursor, true},
		{"another tool's hook", file(`"beforeShellExecution": [{"command": "x"}]`), false},
		{"commented out", file(`"beforeShellExecution": [/* ` + oursCursor + ` */]`), false},
		{"in a note", `{"version": 1, "note": "agentshield hook", "hooks": {}}`, false},
	} {
		if got := CursorHookFile.Removable([]byte(c.data)); got != c.want {
			t.Errorf("%s: Removable = %v, want %v", c.name, got, c.want)
		}
	}
}

// The valid column is Node's `new RegExp`. A pattern the check does not
// follow must read as valid, so the last rows are misses, not mistakes.
func TestJSRegexInvalid(t *testing.T) {
	for _, s := range []string{
		"(", ")", "a)", "[", "[a", `a\`, `[a\]`, "*", "+a", "?", "a**", "a|*", "(*)", "^*", `\b+`,
		"{1}", "a{2}{3}", "a{2,1}", "a{10,9}", "[z-a]", "(?i)", "(?", "(?a:x)", "a???",
	} {
		if !jsRegexInvalid(s) {
			t.Errorf("%q: JavaScript refuses it, the check does not", s)
		}
	}
	for _, s := range []string{
		"", "^git", "a+?", "a{2}?", "a{2,}", "a{1,2}", "{", "a{", "{a}", "a{,2}", "]", "}", `\(`, `[(]`, "[]a]", "[^]",
		"(?:a)+", "(?=a)", "(?!a)b", "(?<=a)b", "(?<!a)b", "(?<n>a)", `(a)\1`, "[a-]", "[-a]", `[\d-a]`, `[\x09-5]`, "a|", "()",
		"[\U0001F600-\ue000]", `[a-\x7a-_]`, `[a-\u007a-_]`, `[a-\171-_]`, `[\d-z-a]`, "[\ufffd-\uf000]",
		`(?<n>a)\k<m>`, "(?<=a)*", // JavaScript refuses these two
	} {
		if jsRegexInvalid(s) {
			t.Errorf("%q: reported as invalid", s)
		}
	}
}
