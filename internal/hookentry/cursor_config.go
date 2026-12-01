package hookentry

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
)

// CursorConfigProblem returns why Cursor would ignore a hooks.json, or ""
// when Cursor would load it (#5113).
//
// Cursor checks the whole file before it runs any hook in it. A file that
// fails runs none of them, so every command runs unevaluated. HookFile.Present
// only looks for AgentShield's entry, so it still finds the hook.
//
// These are Cursor's own top-level rules, read from the Cursor CLI bundle
// (cursor-agent 2026.11.22-e9042b2, dist-package/index.js):
//
//	"number" != typeof t.version                  → "Config version must be a number"
//	!Number.isInteger(t.version) || t.version < 1 → "Config version must be a positive integer"
//	!isObject(t.hooks)                            → "Config hooks must be an object"
//
// Only these rules are mirrored. The entry that setup writes passed Cursor's
// per-hook checks in a live run once "version": 1 was present.
//
// Cursor reads the file as JSON with comments, so the text goes through
// cursorStripComments first (#5114): a file with a comment line is one Cursor
// loads, and reporting it as ignored was a false alarm once the watchdog read
// this function.
func CursorConfigProblem(data []byte) string {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(cursorStripComments(data), &doc); err != nil || doc == nil {
		return "the file is not a JSON object"
	}
	raw, ok := doc["version"]
	if !ok {
		return `it has no "version"; Cursor requires "version": 1`
	}
	var version interface{}
	_ = json.Unmarshal(raw, &version)
	n, isNumber := version.(float64)
	if !isNumber {
		return `"version" is not a number`
	}
	if n != math.Trunc(n) || n < 1 {
		return `"version" is not a positive integer`
	}
	var hooks interface{}
	_ = json.Unmarshal(doc["hooks"], &hooks)
	if _, isObject := hooks.(map[string]interface{}); !isObject {
		return `"hooks" is not an object`
	}
	return ""
}

// The two replacements Cursor's loader makes before JSON.parse, from the same
// bundle (9622.index.js, parseJSONC):
//
//	t = e.replace(/\/\/.*$/gm, "")
//	t = t.replace(/\/\*[\s\S]*?\*\//g, "")
//
// In JavaScript "." stops at \n, \r, U+2028 and U+2029, and with the m flag
// "$" matches before each of them, so the first one removes from "//" to the
// end of that line and nothing more.
var (
	cursorLineComment  = regexp.MustCompile(`//[^\n\r\x{2028}\x{2029}]*`)
	cursorBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// cursorStripComments returns data as Cursor's JSON.parse sees it.
//
// The replacements are textual, not JSON-aware, and this mirrors them as they
// are, in Cursor's order. Two consequences are Cursor's behaviour and must
// stay: a "//" inside a string (a URL in a note, say) is cut to the end of
// its line, so Cursor fails to parse that file and runs no hook from it; and
// a block comment that holds "//" loses its end to the first replacement, so
// that file fails too. A smarter stripper would report those files as loaded
// while every command in Cursor ran unevaluated.
func cursorStripComments(data []byte) []byte {
	if bytes.IndexByte(data, '/') < 0 {
		return data
	}
	out := cursorLineComment.ReplaceAll(data, nil)
	return cursorBlockComment.ReplaceAll(out, nil)
}
