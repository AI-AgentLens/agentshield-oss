package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/logger"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5348: in audit-only mode `agentshield log` says what enforce mode would
// have blocked, and by which rules' records.

// Audit-only records.
const (
	wbOne      = `{"timestamp":"a1","command":"one","cwd":"/w","decision":"AUDIT","flagged":true,"triggered_rules":["r-one"],"reasons":["x"],"mode":"audit-only","original_decision":"BLOCK"}`
	wbTwoRules = `{"timestamp":"a2","command":"two","cwd":"/w","decision":"AUDIT","flagged":true,"triggered_rules":["r-two","r-one","r-one"],"mode":"audit-only","original_decision":"BLOCK"}`
	wbMCP      = `{"timestamp":"a3","tool_name":"probe","arguments":{"target":"x"},"decision":"AUDIT","flagged":true,"triggered_rules":["mcp-r"],"mode":"audit-only","original_decision":"BLOCK","source":"mcp-proxy"}`
	wbNoRule   = `{"timestamp":"a4","command":"bare","cwd":"/w","decision":"AUDIT","flagged":true,"mode":"audit-only","original_decision":"BLOCK"}`
	// The designated-consumer note rides on a BLOCK and is not a rule.
	wbWithNote = `{"timestamp":"a5","command":"note","cwd":"/w","decision":"AUDIT","flagged":true,"triggered_rules":["r-one","protected-path-consumer"],"mode":"audit-only","original_decision":"BLOCK"}`

	// Near misses: none is a would-be block.
	aoAudit    = `{"timestamp":"b1","command":"plain","cwd":"/w","decision":"AUDIT","flagged":true,"triggered_rules":["r-one"],"mode":"audit-only"}`
	aoApproval = `{"timestamp":"b2","command":"ask","cwd":"/w","decision":"AUDIT","flagged":true,"triggered_rules":["r-ask"],"mode":"audit-only","original_decision":"REQUIRE_APPROVAL"}`
	aoSelf     = `{"timestamp":"b3","command":"self","cwd":"/w","decision":"BLOCK","flagged":true,"triggered_rules":["enterprise-self-protect","r-one"],"mode":"audit-only"}`
	aoListed   = `{"timestamp":"b4","command":"listed","cwd":"/w","decision":"BLOCK","flagged":true,"triggered_rules":["r-one","policy-enforce-rules"],"mode":"audit-only"}`
)

var logEntryLine = regexp.MustCompile(`(?m)^\S+ ([ab]?t?\d) (.*)$`)

// logEntries returns the timestamps of the entries listed, and of those marked
// as would-be blocks.
func logEntries(out string) (all, marked string) {
	for _, m := range logEntryLine.FindAllStringSubmatch(out, -1) {
		all += m[1] + " "
		if strings.HasSuffix(m[2], "[WOULD BLOCK]") {
			marked += m[1] + " "
		}
	}
	return strings.TrimSpace(all), strings.TrimSpace(marked)
}

func TestLog_WouldBlock_MarkAndFilters(t *testing.T) {
	home := logHome(t, wbOne, aoAudit, wbTwoRules, aoApproval, aoSelf, wbMCP, aoListed, wbNoRule)
	for _, c := range []struct{ args, all, marked string }{
		{"", "a1 b1 a2 b2 b3 a3 b4 a4", "a1 a2 a3 a4"},
		{"--would-block", "a1 a2 a3 a4", "a1 a2 a3 a4"},
		{"--would-block --last 2", "a3 a4", "a3 a4"},
		{"--last 2", "b4 a4", "a4"},
		{"--would-block --flagged", "a1 a2 a3 a4", "a1 a2 a3 a4"},
		{"--would-block --decision audit", "a1 a2 a3 a4", "a1 a2 a3 a4"},
		{"--decision AUDIT", "a1 b1 a2 b2 a3 a4", "a1 a2 a3 a4"},
		// Kept BLOCKs (self-protection, the enforce list) were stopped.
		{"--decision BLOCK", "b3 b4", ""},
	} {
		t.Run("log "+c.args, func(t *testing.T) {
			got := runLog(t, home, strings.Fields(c.args)...)
			if all, marked := logEntries(got.stdout); got.code != 0 || all != c.all || marked != c.marked {
				t.Errorf("exit %d, entries %q marked %q; want %q marked %q\n%s", got.code, all, marked, c.all, c.marked, got.stdout)
			}
		})
	}

	// The whole entry, so a reader sees which rules the record names.
	const want = "🔍 a2 two [FLAGGED] [WOULD BLOCK]\n     Rules: r-two, r-one, r-one\n     Cwd: /w\n\n"
	if got := runLog(t, home).stdout; !strings.Contains(got, want) {
		t.Errorf("no entry\n%s\nin\n%s", want, got)
	}
}

// The two filters together would match nothing, which reads as "nothing would
// have been blocked".
func TestLog_WouldBlock_WithDecisionBlockIsRefused(t *testing.T) {
	home := logHome(t, wbOne)
	for _, d := range []string{"BLOCK", "allow"} {
		got := runLog(t, home, "--would-block", "--decision", d)
		if got.code == 0 || strings.Contains(got.stdout, "one") || !strings.Contains(got.stderr, "cannot be combined with --decision "+d) {
			t.Errorf("--decision %s: exit %d, stdout %q, stderr %q", d, got.code, got.stdout, got.stderr)
		}
	}
}

// No match says so, on stderr: stdout holds entries only.
func TestLog_WouldBlock_NoneSaysSo(t *testing.T) {
	got := runLog(t, logHome(t, logOldAudit, logBlock, aoAudit), "--would-block")
	if got.code != 0 || got.stdout != "" || !strings.Contains(got.stderr, "None of the 3 entries in this log is a would-be block.") {
		t.Errorf("exit %d, stdout %q, stderr %q", got.code, got.stdout, got.stderr)
	}
}

func wouldBlockSection(out string) string {
	_, section, _ := strings.Cut(out, "  Would have been blocked:")
	return section
}

func TestLog_Summary_CountsWouldBlocksPerRule(t *testing.T) {
	got := runLog(t, logHome(t, wbOne, aoAudit, wbTwoRules, aoApproval, aoSelf, wbMCP, aoListed, wbNoRule, wbWithNote, logOldAudit), "--summary").stdout

	// The totals still count decisions, and list what was really stopped.
	for _, want := range []string{"  AUDIT:           8\n", "  BLOCK:           2\n", "  Blocked commands:\n    b3 self\n    b4 listed\n\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	section := wouldBlockSection(got)
	if !strings.HasPrefix(section, " 5 of the 8 AUDIT events\n") {
		t.Errorf("count: %.40q", section)
	}
	// Most named first; a rule once per event; the note is not a rule. r-two
	// was named beside r-one, so it never stands alone.
	const table = `    Events  Only rule  Rule
         3          2  r-one
         1          1  (no rule named)
         1          1  mcp-r
         1          0  r-two

`
	if !strings.Contains(section, table) {
		t.Errorf("table: got\n%s\nwant\n%s", section, table)
	}
	if strings.Contains(section, "are not counted here") {
		t.Errorf("names an older log that does not exist:\n%s", section)
	}
}

// An audit-only log without would-be blocks answers the question with 0. A log
// with no audit-only record does not raise it (TestLog_OutputWithoutAuditOnly
// Records_Unchanged).
func TestLog_Summary_ZeroWouldBlocks(t *testing.T) {
	got := runLog(t, logHome(t, aoAudit, logAudit), "--summary").stdout
	if section := wouldBlockSection(got); section != " 0 of the 2 AUDIT events\n\n" {
		t.Errorf("section %q", section)
	}
}

// The command reads the current log file only, so the count says when an older
// one exists and how to read it.
func TestLog_Summary_NamesTheRotatedLog(t *testing.T) {
	home := logHome(t, wbOne)
	older := filepath.Join(home, ".agentshield", "audit.jsonl.1")
	if err := os.WriteFile(older, []byte(wbOne+"\n"+wbMCP+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	section := wouldBlockSection(runLog(t, home, "--summary").stdout)
	if !strings.HasPrefix(section, " 1 of the 1 ") || !strings.Contains(section, "agentshield log --summary --log \""+older+"\"") {
		t.Errorf("section:\n%s", section)
	}
	if got := wouldBlockSection(runLog(t, home, "--summary", "--log", older).stdout); !strings.HasPrefix(got, " 2 of the 2 ") {
		t.Errorf("the command it names: %.40q", got)
	}
}

// A record longer than 1 MiB used to make the whole log unreadable
// ("bufio.Scanner: token too long"), and a tool call can be that long.
func TestLog_LongRecordIsRead(t *testing.T) {
	long := `{"timestamp":"a6","command":"` + strings.Repeat("x", 2<<20) + `","decision":"AUDIT","mode":"audit-only","original_decision":"BLOCK","triggered_rules":["r-long"]}`
	got := runLog(t, logHome(t, wbOne, long, wbMCP), "--summary")
	if section := wouldBlockSection(got.stdout); got.code != 0 || !strings.HasPrefix(section, " 3 of the 3 ") || !strings.Contains(section, "  r-long\n") {
		t.Errorf("exit %d, stderr %.200q, section:\n%s", got.code, got.stderr, section)
	}
}

// --last holds N records in memory, whatever the size of the log.
func TestEventTail_KeepsTheLastN(t *testing.T) {
	for _, c := range []struct {
		pushed, n int
		want      string
	}{{0, 3, ""}, {2, 3, "0 1"}, {3, 3, "0 1 2"}, {4, 3, "1 2 3"}, {1000, 3, "997 998 999"}, {7, 1, "6"}} {
		var tail eventTail
		for i := range c.pushed {
			tail.push(logger.AuditEvent{Command: fmt.Sprint(i)}, c.n)
			if len(tail.events) > c.n {
				t.Fatalf("holds %d events, want at most %d", len(tail.events), c.n)
			}
		}
		var got []string
		for _, e := range tail.inOrder() {
			got = append(got, e.Command)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("last %d of %d: %v, want %s", c.n, c.pushed, got, c.want)
		}
	}
}

// Real records, written by the hook and by the MCP proxy on an audit-only
// machine with one rule on the enforce list.
func TestLog_WouldBlock_EndToEnd(t *testing.T) {
	home := erHome(t, erOpts{enforce: []string{erShellRule}})
	hook := func(payload string, wantExit int) {
		t.Helper()
		if inv := invokeAgentshield(t, home, []string{"agentshield", "hook"}, stdinPipe, payload); inv.code != wantExit {
			t.Fatalf("hook: exit %d, want %d (%s)", inv.code, wantExit, inv.stderr)
		}
	}
	hook(erBash(erShellCmd), 2)                               // on the enforce list: stopped
	hook(spBashPayload("echo '{}' "+">"+" "+spHookFile()), 2) // self-protection: stopped
	hook(erBash(erOtherCmd), 0)                               // would-be block
	hook(ppPayload(erTool, erHeld()), 0)                      // would-be block, a tool call
	runStdioProxy(t, home, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+erTool+`","arguments":{"target":"held-1"}}}`)

	got := runLog(t, home, "--would-block").stdout
	if n := strings.Count(got, "[WOULD BLOCK]"); n != 3 || strings.Contains(got, erShellCmd) || strings.Contains(got, "🛑") ||
		!strings.Contains(got, erOtherCmd+" [FLAGGED] [WOULD BLOCK]") || strings.Count(got, "[MCP] "+erTool) != 2 {
		t.Errorf("--would-block (%d marks):\n%s", n, got)
	}
	section := wouldBlockSection(runLog(t, home, "--summary").stdout)
	if !strings.HasPrefix(section, " 3 of the ") || !regexp.MustCompile(` 1 +1  `+erShellOther+`\n`).MatchString(section) ||
		!regexp.MustCompile(` 2 +\d  `+erBlock+`\n`).MatchString(section) ||
		strings.Contains(section, "  "+erShellRule+"\n") || strings.Contains(section, policy.EnforceRulesRuleID) {
		t.Errorf("--summary:\n%s", section)
	}
	if got := runLog(t, home, "--decision", "BLOCK").stdout; strings.Count(got, "🛑") != 2 || strings.Contains(got, "WOULD BLOCK") {
		t.Errorf("--decision BLOCK:\n%s", got)
	}
}
