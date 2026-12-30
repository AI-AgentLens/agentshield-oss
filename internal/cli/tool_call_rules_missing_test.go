package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/logger"
)

// #5654, through the real hook: when part of the rules for a tool call did not
// load, the call's record says which part, by path. The error text stays out,
// because a parse error can quote the file (#4805).
func TestHook_ToolCallRecordNamesMissingRules_5654(t *testing.T) {
	const broken = "rules: QUOTEDTEXT\n"
	write := func(name, content string) func(*testing.T, string) string {
		return func(t *testing.T, configDir string) string {
			t.Helper()
			p := filepath.Join(configDir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}
	}
	unreadable := func(name string) func(*testing.T, string) string {
		return func(t *testing.T, configDir string) string {
			t.Helper()
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("needs a folder this user cannot read, made with file modes")
			}
			p := filepath.Join(configDir, filepath.FromSlash(name))
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
			return p
		}
	}

	for _, c := range []struct {
		name  string
		setup func(*testing.T, string) string // returns the path the note must hold
		noted bool
	}{
		{"tool-call policy file", write("mcp-policy.yaml", broken), true},
		{"tool-call pack file", write("mcp-packs/broken.yaml", broken), true},
		{"tool-call packs folder", unreadable("mcp-packs"), true},
		{"shell pack file, whose protected paths apply", write("packs/broken.yaml", "defaults:\n  protected_paths: QUOTEDTEXT\n"), true},
		{"shell pack subfolder", unreadable("packs/regex"), true},
		{"switched-off tool-call pack", write("mcp-packs/_broken.yaml", broken), false},
		{"switched-off shell pack", write("packs/_broken.yaml", "defaults:\n  protected_paths: QUOTEDTEXT\n"), false},
		{"everything loads", func(*testing.T, string) string { return "" }, false},
	} {
		for tool, payload := range map[string]string{
			"built-in tool": `{"hook_event_name":"PreToolUse","tool_name":"Write","session_id":"s","tool_input":{"file_path":"/tmp/notes.txt","content":"hello"}}`,
			"MCP tool":      `{"hook_event_name":"PreToolUse","tool_name":"mcp__notes__list_notes","session_id":"s","tool_input":{"q":"hello"}}`,
		} {
			t.Run(c.name+"/"+tool, func(t *testing.T) {
				home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
				path := c.setup(t, configDir)

				code, stderr := runHookInChildProcess(t, home, payload)
				if code != 0 {
					t.Fatalf("exit %d; want 0. stderr:\n%s", code, stderr)
				}
				record := readFailSafeAuditLog(t, configDir)
				if strings.Contains(record, "QUOTEDTEXT") {
					t.Errorf("the record quotes the file that did not parse:\n%s", record)
				}
				var event struct {
					Notes []logger.Note `json:"notes"`
				}
				if err := json.Unmarshal([]byte(strings.TrimSpace(record)), &event); err != nil {
					t.Fatalf("want one record, got %q: %v", record, err)
				}
				var details []string
				for _, n := range event.Notes {
					if n.Kind == analyzer.NotePolicyDegraded {
						details = append(details, n.Detail)
					}
				}
				switch {
				case !c.noted && len(details) > 0:
					t.Errorf("notes = %q; want none", details)
				case c.noted && (len(details) != 1 || !strings.Contains(details[0], path)):
					t.Errorf("notes = %q; want one that names %s", details, path)
				}
			})
		}
	}
}
