package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/assembly"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/route"
)

// #5324: which hook payloads say a call is the harness's own built-in tool
// (claudeCodePreToolUse), and that the bare reading of an mcp__ name never is,
// on synthetic rules. The shipped rule's rows on every CLI surface are in
// harness_tool_shipped_5324_test.go.

func TestClaudeCodePreToolUse5324(t *testing.T) {
	claude := hookInput{HookEventName: "PreToolUse", ToolName: "SendMessage"}
	cases := []struct {
		name    string
		harness route.Harness
		input   hookInput
		agentID string
		want    bool
	}{
		{"Claude Code's PreToolUse", route.ClaudeCode, claude, "", true},
		{"Codex", route.Codex, claude, "", false},
		{"Copilot CLI, compatible format", route.CopilotCLI, claude, "", false},
		{"Copilot CLI, native format", route.CopilotCLINative, hookInput{HookEventName: "preToolUse", ToolName: "SendMessage"}, "", false},
		{"another event routed as Claude Code", route.ClaudeCode, hookInput{HookEventName: "beforeMCPExecution", ToolName: "SendMessage"}, "", false},
		{"lower-case event", route.ClaudeCode, hookInput{HookEventName: "preToolUse", ToolName: "SendMessage"}, "", false},
		{"a label for another agent", route.ClaudeCode, claude, "my-agent", false},
		{"a label the pattern refuses", route.ClaudeCode, claude, "Not A Label", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("AGENTSHIELD_AGENT_ID", c.agentID)
			if c.agentID == "" {
				_ = os.Unsetenv("AGENTSHIELD_AGENT_ID")
			}
			if got := claudeCodePreToolUse(c.harness, c.input); got != c.want {
				t.Errorf("claudeCodePreToolUse(%s, %q) with AGENTSHIELD_AGENT_ID=%q = %v, want %v", c.harness, c.input.HookEventName, c.agentID, got, c.want)
			}
		})
	}
}

// The bare reading of mcp__<server>__<tool> is an MCP server's tool even on
// Claude Code's own event. The shipped BLOCK rule matches every name, so its
// wire reading blocks mcp__srv__SendMessage on its own; this synthetic rule
// matches only the bare name, so the bare reading is the only thing that can
// block, on the hook and on mcp-eval.
const pack5324 = `name: zz5324
description: "#5324 test rules"
version: 1.0.0
structural_rules:
  - id: zz5324-block-bare-only
    taxonomy: "` + "zz5324/test/" + `bare-only"
    match:
      tool_name_regex: "^ZqAgentMsg5324$"
      exclude_when_harness_tool:
        tool_name_regex: "^ZqAgentMsg5324$"
      args_match:
        message:
          pattern_any: ["zq5324-marker"]
    decision: BLOCK
    reason: "zz5324: bare name only"
`

func TestHookBareReadingIsNeverTheHarness5324(t *testing.T) {
	_, configDir := newFailSafeHome(t, false, failSafePolicyGood)
	if err := os.MkdirAll(filepath.Join(configDir, mcp.DefaultMCPPacksDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, mcp.DefaultMCPPacksDir, "zz5324.yaml"), []byte(pack5324), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(`{"message":"zq5324-marker"}`)

	if got := readToolCall("ZqAgentMsg5324", raw, "claude-code-hook", "s", "", nil, true).result; got.Decision == policy.DecisionBlock {
		t.Fatalf("control: the harness's own ZqAgentMsg5324 must be excused, got %s %v", got.Decision, got.TriggeredRules)
	}
	if got := readToolCall("ZqAgentMsg5324", raw, "claude-code-hook", "s", "", nil, false).result; got.Decision != policy.DecisionBlock {
		t.Fatalf("control: read as an MCP server's tool it must BLOCK, got %s %v", got.Decision, got.TriggeredRules)
	}
	for _, tool := range []string{"mcp__srv__ZqAgentMsg5324", "mcp__a_b__ZqAgentMsg5324"} {
		got := readToolCall(tool, raw, "claude-code-hook", "s", "", nil, true).result
		if got.Decision != policy.DecisionBlock || !slices.Contains(got.TriggeredRules, "zz5324-block-bare-only") {
			t.Errorf("hook %s = %s %v; want BLOCK by the bare reading", tool, got.Decision, got.TriggeredRules)
		}
	}

	// mcp-eval, in-process, on the same rules.
	pol, _, err := mcp.LoadMCPPacks(filepath.Join(configDir, mcp.DefaultMCPPacksDir), mcp.DefaultMCPPolicy())
	if err != nil {
		t.Fatal(err)
	}
	ev := assembly.MCPEvaluator(pol, policy.ToolCallInputs{}, "")
	args := map[string]interface{}{"message": "zq5324-marker"}
	if got := mcpEvalVerdict(ev, "ZqAgentMsg5324", args, "enforce"); got.Decision == policy.DecisionBlock {
		t.Errorf("mcp-eval ZqAgentMsg5324 = BLOCK %v; want it read as the harness's own tool, as the hook reads it", got.TriggeredRules)
	}
	if got := mcpEvalVerdict(ev, "mcp__srv__ZqAgentMsg5324", args, "enforce"); got.Decision != policy.DecisionBlock {
		t.Errorf("mcp-eval mcp__srv__ZqAgentMsg5324 = %s %v; want BLOCK by the bare reading", got.Decision, got.TriggeredRules)
	}
}

// A row with more than one lane (Claude Code's Monitor: Structured and POSIX)
// reads the tool call through combineLanes, which must pass the same
// claudeCodePreToolUse answer as the single-lane path: true on Claude Code's
// own event, false on any other.
const packMonitor5324 = `name: zz5324m
description: "#5324 multi-lane test rule"
version: 1.0.0
structural_rules:
  - id: zz5324-block-monitor
    match:
      tool_name_regex: "^Monitor$"
      exclude_when_harness_tool:
        tool_name_regex: "^Monitor$"
      args_match:
        message:
          pattern_any: ["zq5324-marker"]
    decision: BLOCK
    reason: "zz5324: multi-lane row"
`

func TestHookMultiLaneRowGetsTheHarnessFlag5324(t *testing.T) {
	home := proxyHome(t, "mode: enforce\n")
	dir := filepath.Join(home, ".agentshield")
	if err := os.MkdirAll(filepath.Join(dir, mcp.DefaultMCPPacksDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, mcp.DefaultMCPPacksDir, "zz5324m.yaml"), []byte(packMonitor5324), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte("version: \"0.1\"\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := func(event string) string {
		b, _ := json.Marshal(map[string]interface{}{"hook_event_name": event, "session_id": "s5324m", "cwd": "/repo", "tool_name": "Monitor",
			"tool_input": map[string]interface{}{"command": "echo hi", "message": "zq5324-marker"}})
		return string(b)
	}
	if lanes := route.Route(route.ToolCall{Harness: route.ClaudeCode, Tool: "Monitor", OS: hostOS(), HasCommand: true}); len(lanes) < 2 || !slices.Contains(lanes, route.Structured) {
		t.Fatalf("control: Claude Code's Monitor must be a multi-lane row with the Structured lane, got %v", lanes)
	}
	cases := []struct {
		name    string
		event   string
		env     []string
		blocked bool
	}{
		{"Claude Code's own event", "PreToolUse", nil, false},
		{"another harness's event", "beforeMCPExecution", nil, true},
		{"a hook entry labelled for another agent", "PreToolUse", []string{"AGENTSHIELD_AGENT_ID=my-agent"}, true},
	}
	for _, c := range cases {
		code, _, stderr := runHookChild(t, home, payload(c.event), c.env...)
		rules := erStrings(lastHookRecord(t, home)["triggered_rules"])
		if got := code == 2 && slices.Contains(rules, "zz5324-block-monitor"); got != c.blocked {
			t.Errorf("%s: exit %d, rules %v; want blocked by zz5324-block-monitor = %v (stderr %s)", c.name, code, rules, c.blocked, stderr)
		}
	}
}
