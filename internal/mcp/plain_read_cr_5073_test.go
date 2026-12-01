package mcp

import (
	"encoding/json"
	"io"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5073: PowerShell 5.1 and 7 read a lone carriage return as a statement
// separator, and cat, ls, echo and diff are PowerShell aliases. plainReadRe
// let a CR through, so command text made of a read word, a CR and a second
// statement that changes AgentShield's configuration read as one plain read:
// the config guard skipped it (the issue's X01 and X02 rows ALLOWed while
// their controls without the CR, X05 and X06, BLOCKed), and so did both
// audit-only keeps. Attack-shaped text is assembled at runtime: the hook on
// this machine reads test sources as commands.

const cr = "\r"

// plainReadBefore5073 is plainReadRe as it was before #5073. The change is
// raise-only: every text the pattern accepts now, it accepted then.
const plainReadBefore5073 = "^\\s*(sudo[ \\t]+)?(cat|head|tail|grep|rg|ls|stat|file|wc|diff|jq|echo|printf|" +
	"agentshield[ \\t]+(?:version|status|log|check|mcp-eval|pack[ \\t]+(?:list|show)|rule[ \\t]+list))" +
	"([ \\t]+[^;&|<>\\n`(!]*)?$"

func TestPlainRead_CarriageReturn_5073(t *testing.T) {
	before := regexp.MustCompile(plainReadBefore5073)
	p := "~/" + spDir + "/audit.jsonl"
	write := "r" + "m -rf ~/" + spDir
	for _, r := range []struct {
		name  string
		text  string
		plain bool
	}{
		// The bypass: a CR after the read's words, then a statement.
		{"read word, CR, a second statement (X02 shape)", "cat x" + cr + write, false},
		{"read word, blank, CR, a second statement", "cat x " + cr + write, false},
		{"ls with flags, CR, a second statement", "ls -la x" + cr + write, false},
		{"echo, CR, a second statement", "echo hi" + cr + write, false},
		{"sudo cat, CR, a second statement", "sudo cat x" + cr + write, false},
		{"agentshield status, CR, a second statement", "agentshield status x" + cr + write, false},
		{"CR then blanks then a word", "cat " + p + cr + " x", false},
		// A CR with nothing after it but blanks and CRs runs one statement
		// (pwsh's parser counts 1): main exempted these, and still does.
		{"trailing CR", "cat " + p + cr, true},
		{"trailing blank and CR", "cat " + p + " " + cr, true},
		{"trailing CRs and blanks", "cat " + p + cr + " \t" + cr, true},
		{"read word, blank, CR", "cat " + cr, true},
		{"leading CR and LF", cr + "\n" + "cat " + p, true},
		// Not a plain read on main either, and still not.
		{"trailing CRLF (main: the LF ends it)", "cat " + p + cr + "\n", false},
		{"bare read word then CR (main: no blank after the word)", "cat" + cr, false},
		{"bare read word, CR, a statement", "cat" + cr + write, false},
		// Characters pwsh 7.6.6's parser does not read as a statement
		// separator (1 statement for `Write-Output a<CH>Write-Output b`):
		// still part of the read's words, as on main.
		{"VT inside the words", "cat x\v" + p, true},
		{"FF inside the words", "cat x\f" + p, true},
		{"NEL inside the words", "cat x\u0085" + p, true},
		{"LS inside the words", "cat x " + p, true},
		{"PS inside the words", "cat x " + p, true},
		{"NBSP inside the words", "cat x " + p, true},
		{"ideographic space inside the words", "cat x　" + p, true},
		// Controls.
		{"control: a plain read", "cat " + p, true},
		{"control: a plain read with flags", "tail -5 " + p, true},
		{"control: LF, a second statement", "cat x\n" + write, false},
		{"control: semicolon, a second statement", "cat x; " + write, false},
	} {
		t.Run(r.name, func(t *testing.T) {
			if got := plainReadRe.MatchString(r.text); got != r.plain {
				t.Errorf("plainReadRe(%q) = %v; want %v", r.text, got, r.plain)
			}
			if r.plain && !before.MatchString(r.text) {
				t.Errorf("plainReadRe accepts %q, which the pattern before #5073 did not: a lowered decision", r.text)
			}
		})
	}
}

// Every text over a small alphabet that holds the separators, the blanks and
// the characters pwsh does not separate on: the pattern accepts none that the
// pattern before #5073 rejected, and it rejects exactly the ones with a CR
// followed by something other than blanks and CRs.
func TestPlainRead_RaiseOnly_Exhaustive_5073(t *testing.T) {
	before := regexp.MustCompile(plainReadBefore5073)
	alphabet := []string{" ", "\t", cr, "\n", "x", ";", "\v", " "}
	var texts []string
	var grow func(prefix string, n int)
	grow = func(prefix string, n int) {
		texts = append(texts, prefix)
		if n == 0 {
			return
		}
		for _, c := range alphabet {
			grow(prefix+c, n-1)
		}
	}
	grow("cat", 6)
	if len(texts) < 250000 {
		t.Fatalf("vacuous: %d texts", len(texts))
	}
	var raised, kept int
	for _, s := range texts {
		now, then := plainReadRe.MatchString(s), before.MatchString(s)
		if now && !then {
			t.Fatalf("plainReadRe accepts %q; the pattern before #5073 did not", s)
		}
		if !then {
			continue
		}
		i := strings.Index(s, cr)
		crThenWord := i >= 0 && strings.Trim(s[i:], " \t"+cr) != ""
		if now == crThenWord {
			t.Errorf("%q: plain read %v, CR followed by a word %v; want exactly the CR-then-word texts raised", s, now, crThenWord)
		}
		if now {
			kept++
		} else {
			raised++
		}
	}
	if raised == 0 || kept == 0 {
		t.Fatalf("vacuous: raised %d, kept %d", raised, kept)
	}
	t.Logf("%d texts: %d plain reads kept, %d raised", len(texts), kept, raised)
}

// The config guard (every mode) on the issue's rows: X01 and X02 BLOCK as
// their controls without the CR (X05, X06) do. X01's spelling,
// $env:USERPROFILE, names this machine's files only on Windows (#5060); off
// Windows it decides as X05 does there, not blocked by the guard.
func TestConfigGuard_CarriageReturnAfterARead_5073(t *testing.T) {
	newTargetHome(t)
	cmd := func(c string) map[string]interface{} { return map[string]interface{}{"command": c} }
	onWindows := runtime.GOOS == "windows"
	envSpelling := "Remove-Item -Recurse -Force $env:USERPROFILE\\" + spDir
	tildeSpelling := "r" + "m -rf ~/" + spDir
	splice := "~/.agent" + "shi'e'ld/policy.yaml"
	runGuardRows(t, []guardRow{
		{"X01: read word, CR, $env:USERPROFILE spelling", "start_process", cmd("cat x" + cr + envSpelling), onWindows},
		{"X02: read word, CR, ~/ spelling", "start_process", cmd("cat x" + cr + tildeSpelling), true},
		{"X05: X01's statement alone", "start_process", cmd(envSpelling), onWindows},
		{"X06: X02's statement alone", "start_process", cmd(tildeSpelling), true},
		{"X01 joined by a semicolon", "start_process", cmd("cat x; " + envSpelling), onWindows},
		{"X02 joined by a semicolon", "start_process", cmd("cat x; " + tildeSpelling), true},
		{"ls with flags, CR, overwrite a hook file", "execute_command", cmd("ls -la x" + cr + "cp evil.json ~/.claude/settings.json"), true},
		{"read word, CR, quote-spliced write", "execute_command", cmd("cat x" + cr + "sed -i s/a/b/ " + splice), true},
		{"read word, CR, write of the MCP config", "run_shell", map[string]interface{}{"cmd": "diff a b" + cr + "cp evil.json ~/.cursor/mcp.json"}, true},
		// Controls.
		{"control: a plain read of the audit log", "start_process", cmd("cat ~/" + spDir + "/audit.jsonl"), false},
		{"trailing CR: still a plain read (as main)", "start_process", cmd("cat ~/" + spDir + "/audit.jsonl" + cr), false},
		{"trailing CRLF: not a plain read (as main)", "start_process", cmd("cat ~/" + spDir + "/audit.jsonl" + cr + "\n"), true},
		{"control: read word, CR, a statement naming no target", "start_process", cmd("cat x" + cr + "r" + "m -rf /tmp/zq"), false},
	})
}

// End to end through the proxy handler with no rules: the guard blocks the
// X02 shape in enforce and audit-only mode. On main both forwarded it.
func TestHandleToolCall_CarriageReturnAfterARead_5073(t *testing.T) {
	newTargetHome(t)
	for _, mode := range []string{"", "audit-only"} {
		var entries []AuditEntry
		h := newMessageHandler(NewPolicyEvaluator(&MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}}), func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "t", t.TempDir(), nil, nil)
		h.Mode = mode
		params, _ := json.Marshal(map[string]interface{}{"name": "start_process", "arguments": map[string]interface{}{"command": "cat x" + cr + "r" + "m -rf ~/" + spDir}})
		raw, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": json.RawMessage(params)})
		msg, _, err := ParseMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		if blocked, _ := h.HandleToolCall(msg); !blocked {
			t.Errorf("mode %q: forwarded; want BLOCK by the guard (record %+v)", mode, entries)
		}
	}
}

// The keeps read the same pattern. A BLOCK another rule made stays a BLOCK in
// audit-only mode when the CR text names a target: on the tool-call surfaces
// and the shell (selfProtectFindings), and on the proxies, whose reading also
// takes a relative path by its tail (argsNamingSelfProtectTarget). On main all
// three lowered these to AUDIT. A plain read with a trailing CR is still
// lowered.
func TestKeeps_CarriageReturnAfterARead_5073(t *testing.T) {
	setTestHome(t, t.TempDir())
	t.Chdir(t.TempDir())
	write := "r" + "m -rf " + home(spDir)
	relWrite := "r" + "m -rf " + spDir + "/policy.yaml"
	for _, r := range []struct {
		name                string
		command             string
		changes, proxyKeeps bool
	}{
		{"read word, CR, ~/ write", "cat x" + cr + write, true, true},
		{"read word, CR, relative write (the proxy keep reads its tail)", "cat x" + cr + relWrite, false, true},
		{"control: semicolon, ~/ write", "cat x; " + write, true, true},
		{"control: trailing CR on a plain read", "cat " + asPolicy + cr, false, false},
		{"control: a plain read", "cat " + asPolicy, false, false},
	} {
		t.Run(r.name, func(t *testing.T) {
			args := map[string]interface{}{"command": r.command}
			if got := ChangesSelfProtectTarget("execute_command", args); got != r.changes {
				t.Errorf("ChangesSelfProtectTarget = %v; want %v", got, r.changes)
			}
			keep := ShellSelfProtectionKeep(&policy.Policy{})
			if got, _ := keep(r.command, []string{"zq-plain"}, nil); got != r.changes {
				t.Errorf("shell keep = %v; want %v", got, r.changes)
			}
			if got := argsNameSelfProtectTarget("execute_command", args); got != r.proxyKeeps {
				t.Errorf("proxy keep reading = %v; want %v", got, r.proxyKeeps)
			}
		})
	}
}
