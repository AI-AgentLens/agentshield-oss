package hookentry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// cursorHookEvents are the keys Cursor accepts under "hooks", from the CLI
// bundle 2026.11.22-e9042b2 (../hooks/dist/hook-step.js). Any other key makes
// it reject the whole file. A newer Cursor may know more, so the message for
// an unknown key names the version this list is from.
var cursorHookEvents = map[string]bool{
	"beforeShellExecution": true, "beforeMCPExecution": true,
	"afterShellExecution": true, "afterMCPExecution": true,
	"beforeReadFile": true, "afterFileEdit": true,
	"beforeTabFileRead": true, "afterTabFileEdit": true,
	"stop": true, "beforeSubmitPrompt": true,
	"afterAgentResponse": true, "afterAgentThought": true,
	"sessionStart": true, "sessionEnd": true, "preCompact": true,
	"subagentStart": true, "subagentStop": true,
	"preToolUse": true, "postToolUse": true, "postToolUseFailure": true,
	"workspaceOpen": true,
}

// decodeCursorConfig reads a hooks.json as Cursor does: comments stripped,
// then one JSON value and nothing after it. Numbers stay as written, because
// JSON.parse reads 1e999 as Infinity where a float64 decode refuses the file
// (#5184 item 3).
func decodeCursorConfig(data []byte) (map[string]interface{}, bool) {
	dec := json.NewDecoder(bytes.NewReader(cursorStripComments(data)))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	doc, ok := v.(map[string]interface{})
	return doc, ok
}

// cursorNumber is v as the number JavaScript reads, and whether it is one.
// ParseFloat returns an infinity for a number out of range, as JSON.parse does.
func cursorNumber(v interface{}) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, _ := strconv.ParseFloat(n.String(), 64)
	return f, true
}

// cursorHooksProblem mirrors Cursor's checks below "hooks" (the validator
// ../hooks/dist/validators/hooksConfig.js of the same bundle). One bad hook,
// under any event, and Cursor runs none of the file's hooks (#5184).
func cursorHooksProblem(hooks map[string]interface{}) string {
	events := make([]string, 0, len(hooks))
	for event := range hooks {
		events = append(events, event)
	}
	sort.Strings(events)
	for _, event := range events {
		if !cursorHookEvents[event] {
			return fmt.Sprintf("%q is not a hook event of Cursor 2026.11.22, and one unknown event makes Cursor reject the file", event)
		}
		list, ok := hooks[event].([]interface{})
		if !ok {
			return fmt.Sprintf("%q is not a list of hooks", event)
		}
		for i, h := range list {
			if problem := cursorHookProblem(h); problem != "" {
				return fmt.Sprintf("hook %d under %q: %s", i+1, event, problem)
			}
		}
	}
	return ""
}

// cursorHookProblem mirrors the checks on one hook. A key that is there with
// the value null is not a missing key: Cursor rejects it, except loop_limit.
func cursorHookProblem(h interface{}) string {
	hook, ok := h.(map[string]interface{})
	if !ok {
		return "it is not an object"
	}
	kind, hasKind := hook["type"]
	switch {
	case !hasKind || kind == "command":
		if _, ok := hook["command"].(string); !ok {
			return `its "command" is not a string`
		}
	case kind == "prompt":
		if s, ok := hook["prompt"].(string); !ok || jsBlank(s) {
			return `its "prompt" is missing or empty`
		}
		if model, has := hook["model"]; has {
			if s, ok := model.(string); !ok || jsBlank(s) {
				return `its "model" is not a name`
			}
		}
	default:
		return `its "type" is not "command" or "prompt"`
	}
	if m, has := hook["matcher"]; has {
		s, ok := m.(string)
		if !ok {
			return `its "matcher" is not a string`
		}
		if s != "*" && jsRegexInvalid(s) { // "*" means every command; Cursor does not compile it
			return `its "matcher" is not a valid regular expression`
		}
	}
	if v, has := hook["timeout"]; has {
		if n, ok := cursorNumber(v); !ok || n <= 0 {
			return `its "timeout" is not a positive number`
		}
	}
	if v, has := hook["loop_limit"]; has && v != nil {
		if n, ok := cursorNumber(v); !ok || !isPositiveInteger(n) {
			return `its "loop_limit" is not a positive integer`
		}
	}
	if v, has := hook["failClosed"]; has {
		if _, ok := v.(bool); !ok {
			return `its "failClosed" is not true or false`
		}
	}
	return ""
}

// jsBlank reports whether JavaScript's trim() leaves nothing of s.
func jsBlank(s string) bool { return strings.Trim(s, jsSpace) == "" }

const jsSpace = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

// cursorRunsHook reports whether Cursor runs `agentshield hook` for every
// command, given a file it loads: a hook under beforeShellExecution whose
// command holds the entry, that is a command hook, that has no matcher
// leaving commands out, and whose answer Cursor waits for. Cursor tests a
// matcher against the command text and skips the hook when it does not match,
// and a "prompt" hook never runs its command, so an entry with either is in
// the file and evaluates nothing.
func (f HookFile) cursorRunsHook(goos string, isFile func(string) bool, data []byte) bool {
	doc, ok := decodeCursorConfig(data)
	if !ok {
		return false
	}
	hooks, _ := doc["hooks"].(map[string]interface{})
	list, _ := hooks[f.Event].([]interface{})
	for _, h := range list {
		hook, _ := h.(map[string]interface{})
		if !f.cursorHookIsOurs(goos, isFile, hook) {
			continue
		}
		if kind, has := hook["type"]; has && kind != "command" {
			continue
		}
		if n, ok := cursorNumber(hook["timeout"]); ok && n > cursorLongestTimeout {
			continue
		}
		matcher, _ := hook["matcher"].(string)
		if cursorMatchesEverything[matcher] {
			return true
		}
	}
	return false
}

// cursorLongestTimeout is the longest "timeout", in seconds, Cursor can keep.
// It passes 1000 times the value to setTimeout, and Node turns a delay past
// 2^31-1 ms into 1 ms: the hook is stopped at once and the command runs.
const cursorLongestTimeout = (1<<31 - 1) / 1000.0

// cursorMatchesEverything lists the matchers that leave no command out, as
// Node's RegExp reads them; no matcher is "". Those that need a character
// (".", ".+") miss only a command with nothing on any line. "^.*$" and "^.+"
// are not here: they miss a command of two lines, or one that starts with a
// line break. Any other way to write such a matcher is reported as one that
// leaves commands out.
var cursorMatchesEverything = map[string]bool{
	"": true, "*": true,
	".*": true, "^.*": true, ".*$": true, "(.*)": true, "^(.*)": true, "(?:.*)": true, ".*?": true,
	".": true, ".+": true, "(.+)": true, "(?:.+)": true,
	"^": true, "$": true, "(?:)": true,
	`[\s\S]*`: true, `^[\s\S]*`: true, `^[\s\S]*$`: true, `[\s\S]+`: true, `^[\s\S]+$`: true, `[\s\S]`: true,
}

// cursorHookIsOurs reports whether a hook's command holds the entry.
func (f HookFile) cursorHookIsOurs(goos string, isFile func(string) bool, hook map[string]interface{}) bool {
	cmd, _ := hook[f.Field].(string)
	return strings.Contains(cmd, HookCommand) ||
		(goos == "windows" && isWindowsHookCommand(cmd) && isFile(windowsProgram(cmd)))
}

// Removable reports whether --disable has something to set aside. That is
// more than Has for Cursor's file: an entry Cursor runs for some commands
// only, or under another event, is still ours to remove. A file that cannot
// be read as JSON is judged by its text.
func (f HookFile) Removable(data []byte) bool {
	if f.Has(data) {
		return true
	}
	if !f.Comments {
		return false
	}
	doc, ok := decodeCursorConfig(data)
	if !ok {
		return bytes.Contains(cursorStripComments(data), []byte(HookCommand))
	}
	hooks, _ := doc["hooks"].(map[string]interface{})
	for _, event := range hooks {
		list, _ := event.([]interface{})
		for _, h := range list {
			hook, _ := h.(map[string]interface{})
			if f.cursorHookIsOurs(runtime.GOOS, anyProgram, hook) {
				return true
			}
		}
	}
	return false
}
