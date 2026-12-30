package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `agentshield log` output that scripts can depend on, pinned byte for byte.
// #5348 added marks, a filter and a summary section for audit-only mode, and
// none of it may show on a log that holds no audit-only record. This file uses
// nothing #5348 added, so it runs on the code before it too, where it passes.

// logHome is a scratch HOME whose audit log holds the given lines.
func logHome(t *testing.T, lines ...string) string {
	t.Helper()
	home := proxyHome(t, "")
	path := filepath.Join(home, ".agentshield", "audit.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func runLog(t *testing.T, home string, args ...string) invocation {
	t.Helper()
	return invokeAgentshield(t, home, append([]string{"agentshield", "log"}, args...), stdinDevNull, "")
}

// Timestamps are not RFC 3339, so they print as written in any time zone.
const (
	// Written before `mode` and `original_decision` existed.
	logOldAudit = `{"timestamp":"t1","command":"old audit","cwd":"/w","decision":"AUDIT","flagged":true,"triggered_rules":["r-old"],"reasons":["old reason"]}`
	logOldBlock = `{"timestamp":"t2","command":"old block","cwd":"/w","decision":"BLOCK","flagged":true,"triggered_rules":["r-old-block"],"reasons":["why"]}`
	// Enforce mode.
	logAllow      = `{"timestamp":"t3","command":"ls","cwd":"/w","decision":"ALLOW","mode":"enforce","source":"claude-code-hook"}`
	logAudit      = `{"timestamp":"t4","command":"make","cwd":"/w","decision":"AUDIT","flagged":true,"mode":"enforce"}`
	logBlock      = `{"timestamp":"t5","command":"bad thing","cwd":"/w","decision":"BLOCK","flagged":true,"triggered_rules":["r-a","r-b"],"reasons":["a","b"],"mode":"enforce"}`
	logError      = `{"timestamp":"t6","command":"odd","cwd":"/w","decision":"AUDIT","flagged":true,"mode":"enforce","error":"boom"}`
	logMCPBlock   = `{"timestamp":"t7","tool_name":"probe","arguments":{"target":"x"},"decision":"BLOCK","flagged":true,"triggered_rules":["mcp-r"],"mode":"enforce","source":"mcp-proxy"}`
	logNotARecord = `{"timestamp":`
)

func TestLog_OutputWithoutAuditOnlyRecords_Unchanged(t *testing.T) {
	home := logHome(t, logOldAudit, logOldBlock, logNotARecord, "", logAllow, logAudit, logBlock, logError, logMCPBlock)

	const (
		oldAudit = "🔍 t1 old audit [FLAGGED]\n     Rules: r-old\n     Reason: old reason\n     Cwd: /w\n\n"
		oldBlock = "🛑 t2 old block [FLAGGED]\n     Rules: r-old-block\n     Reason: why\n     Cwd: /w\n\n"
		allow    = "✅ t3 ls\n     Source: claude-code-hook\n     Cwd: /w\n\n"
		audit    = "🔍 t4 make [FLAGGED]\n     Cwd: /w\n\n"
		block    = "🛑 t5 bad thing [FLAGGED]\n     Rules: r-a, r-b\n     Reason: a\n     Reason: b\n     Cwd: /w\n\n"
		failed   = "🔍 t6 odd [FLAGGED]\n     Error: boom\n     Cwd: /w\n\n"
		mcpBlock = "🛑 t7 [MCP] probe x [FLAGGED]\n     Rules: mcp-r\n     Source: mcp-proxy\n     target: x\n\n"
		summary  = `═══════════════════════════════════════════
  AgentShield Audit Summary
═══════════════════════════════════════════
  Total events:    7
  ALLOW:           1
  AUDIT:           3
  BLOCK:           3
  Errors:          1
═══════════════════════════════════════════
  First event:     t1
  Last event:      t7

  Blocked commands:
    t2 old block
    t5 bad thing
    t7 

`
	)
	for _, c := range []struct {
		args string
		want string
	}{
		{"", oldAudit + oldBlock + allow + audit + block + failed + mcpBlock},
		{"--last 2", failed + mcpBlock},
		{"--last 99", oldAudit + oldBlock + allow + audit + block + failed + mcpBlock},
		{"--decision block", oldBlock + block + mcpBlock},
		{"--decision BLOCK --last 1", mcpBlock},
		{"--decision AUDIT --flagged", oldAudit + audit + failed},
		{"--flagged --last 1", mcpBlock},
		{"--decision ALLOW --flagged", ""},
		{"--summary", summary},
		{"--summary --decision BLOCK --last 1", summary},
	} {
		t.Run("log "+c.args, func(t *testing.T) {
			got := runLog(t, home, strings.Fields(c.args)...)
			if got.code != 0 || got.stdout != c.want || got.stderr != "" {
				t.Errorf("exit %d, stderr %q, stdout:\n%s\nwant:\n%s", got.code, got.stderr, got.stdout, c.want)
			}
		})
	}
}

func TestLog_EmptyLog_Unchanged(t *testing.T) {
	const want = `No audit log entries yet.

Decisions are logged when an agent (Claude Code, Cursor, etc.) actually
invokes a tool that fires a rule. To test a rule without execution, use:
  agentshield check --shell "<command>"
  agentshield mcp-eval --tool <name> --arg key=value
`
	for name, home := range map[string]string{
		"no file":          proxyHome(t, ""),
		"nothing readable": logHome(t, logNotARecord),
	} {
		for _, args := range [][]string{nil, {"--summary"}, {"--last", "5"}} {
			if got := runLog(t, home, args...); got.code != 0 || got.stdout != want {
				t.Errorf("%s, log %v: exit %d, stdout:\n%s", name, args, got.code, got.stdout)
			}
		}
	}
}
