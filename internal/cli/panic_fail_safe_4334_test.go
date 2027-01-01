package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/datalabel"
	"github.com/AI-AgentLens/agentshield/internal/logger"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// TestHook_PanicIsAFailedEvaluation_4334 crashes the real hook, in a child
// process, at a point on each evaluation path. A harness sees the exit code
// and the owner sees the record, so both are asserted. On main every row
// exits 2 with no record.
func TestHook_PanicIsAFailedEvaluation_4334(t *testing.T) {
	write := map[string]interface{}{"file_path": "/work/notes.txt", "content": "hello"}
	calls := []struct {
		name, payload string
		points        []string
	}{
		{"Bash", claudeShaped(t, "PreToolUse", "Bash", routingCmd(routingBenign), nil), []string{"load", "evaluate"}},
		{"Codex shell", claudeShaped(t, "PreToolUse", "Bash", routingCmd(routingBenign), map[string]interface{}{"turn_id": "turn-1"}), []string{"evaluate"}},
		{"PowerShell", claudeShaped(t, "PreToolUse", "PowerShell", routingCmd("Get-Date"), nil), []string{"load", "evaluate"}},
		{"Monitor", claudeShaped(t, "PreToolUse", "Monitor", monitorInput(routingPollLoop), nil), []string{"load", "evaluate"}},
		{"Write", claudeShaped(t, "PreToolUse", "Write", write, nil), []string{"evaluate", "mcp-load"}},
		{"MCP tool", claudeShaped(t, "PreToolUse", "mcp__files__write_file", write, nil), []string{"evaluate"}},
	}
	hosts := []struct {
		name, managedJSON, modeYAML string
		exit                        int
		decision, rule, mode        string
	}{
		{"audit-only", "", "mode: audit-only\n", 0, "AUDIT", evalErrorRuleID, "audit-only"},
		{"enforce", "", "mode: enforce\n", 0, "AUDIT", evalErrorRuleID, "enforce"},
		{"managed", `{"managed": true}`, "mode: enforce\n", 0, "AUDIT", evalErrorRuleID, "enforce"},
		{"managed fail_closed", `{"managed": true, "fail_closed": true}`, "mode: enforce\n", 2, "BLOCK", failClosedRuleID, "managed"},
		{"managed fail_closed audit-only", `{"managed": true, "fail_closed": true}`, "mode: audit-only\n", 2, "BLOCK", failClosedRuleID, "managed"},
	}
	for _, c := range calls {
		for _, point := range c.points {
			for _, h := range hosts {
				t.Run(c.name+"/"+point+"/"+h.name, func(t *testing.T) {
					home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
					writeHostFiles4334(t, configDir, h.managedJSON, h.modeYAML)

					code, _, stderr := runHookChild(t, home, c.payload, envTestHookPanic+"="+point)

					if code != h.exit {
						t.Fatalf("exit %d, want %d. stderr:\n%s", code, h.exit, stderr)
					}
					if point == "load" {
						// Nothing is open yet, so there is no local line: the
						// record goes to the SaaS only, as a config-load failure's does.
						if !strings.Contains(stderr, "test crash at load") {
							t.Errorf("stderr does not say why:\n%s", stderr)
						}
						return
					}
					e := oneEvent(t, configDir)
					if e.Mode != h.mode {
						t.Errorf("record mode %q, want %q", e.Mode, h.mode)
					}
					if e.Decision != h.decision || !containsStr(e.TriggeredRules, h.rule) || !strings.Contains(e.Error, "test crash at "+point) {
						t.Errorf("record: decision %q, rules %v, error %q; want %s by %s carrying the panic", e.Decision, e.TriggeredRules, e.Error, h.decision, h.rule)
					}
				})
			}
		}
	}
}

// TestHook_NoPanic_Control_4334: the same calls without a crash carry no
// error and no fail-safe rule, so the rows above measure the crash.
func TestHook_NoPanic_Control_4334(t *testing.T) {
	home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
	code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", "Bash", routingCmd(routingBenign), nil))
	if e := oneEvent(t, configDir); code != 0 || e.Error != "" || containsStr(e.TriggeredRules, evalErrorRuleID) {
		t.Fatalf("exit %d, error %q, rules %v. stderr:\n%s", code, e.Error, e.TriggeredRules, stderr)
	}
}

// TestHook_AnalyzerCrash_4334 crashes one real analyzer inside the pipeline.
// The other analyzers' BLOCK stands, except where the host refuses what it
// could not evaluate, and the one record says what crashed, on a Monitor call
// too, whose kept record is the tool lane's.
func TestHook_AnalyzerCrash_4334(t *testing.T) {
	const crash = "test crash in the "
	hosts := []struct {
		name, managedJSON, modeYAML string
		failClosed, auditOnly       bool
	}{
		{"audit-only", "", "mode: audit-only\n", false, true},
		{"enforce", "", "mode: enforce\n", false, false},
		{"managed fail_closed", `{"managed": true, "fail_closed": true}`, "mode: enforce\n", true, false},
		{"managed fail_closed audit-only", `{"managed": true, "fail_closed": true}`, "mode: audit-only\n", true, true},
	}
	for _, name := range []string{"regex", "semantic", "guardian"} {
		for _, tool := range []string{"Bash", "Monitor"} {
			for _, destructive := range []bool{false, true} {
				for _, h := range hosts {
					t.Run(fmt.Sprintf("%s/%s/destructive=%v/%s", name, tool, destructive, h.name), func(t *testing.T) {
						cmd := routingBenign
						if destructive {
							cmd = routingDestructive()
						}
						input := routingCmd(cmd)
						if tool == "Monitor" {
							input = monitorInput(cmd)
						}
						home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
						writeHostFiles4334(t, configDir, h.managedJSON, h.modeYAML)
						code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", tool, input, nil), envTestHookPanic+"=analyzer:"+name)
						e := oneEvent(t, configDir)
						wantCode, want := 0, "AUDIT"
						if h.failClosed || destructive && !h.auditOnly {
							wantCode, want = 2, "BLOCK"
						}
						if code != wantCode || e.Decision != want {
							t.Fatalf("exit %d, record %s by %v; want exit %d, %s. stderr:\n%s", code, e.Decision, e.TriggeredRules, wantCode, want, stderr)
						}
						stands := destructive && !h.failClosed
						if stands {
							if containsStr(e.TriggeredRules, evalErrorRuleID) || len(e.TriggeredRules) == 0 || !slices.Contains(noteKinds(e.Notes), "policy_degraded") {
								t.Errorf("rules %v, notes %v; want the other analyzers' rule and a policy_degraded note", e.TriggeredRules, noteKinds(e.Notes))
							}
							return
						}
						if !strings.Contains(e.Error, crash+name) {
							t.Errorf("error %q; want it to name the crash", e.Error)
						}
						if h.failClosed && !containsStr(e.TriggeredRules, failClosedRuleID) {
							t.Errorf("rules %v; want %s", e.TriggeredRules, failClosedRuleID)
						}
					})
				}
			}
		}
	}
}

// TestHook_AnalyzerCrash_LaterReadings_4334: these spellings BLOCK in a later
// reading of the command, not in the first. A crash in an analyzer that
// decides none of them must not cancel that reading.
func TestHook_AnalyzerCrash_LaterReadings_4334(t *testing.T) {
	target := "/etc" // evaluated, never run
	rows := map[string]string{
		"program path": "/bin/rm -rf " + target,
		"quoted flag":  `rm "-rf" ` + target,
		"letter case":  "RM -rf " + target,
		"plus c":       "bash +c 'rm -rf " + target + "'",
		"emitted text": `eval "$(printf 'rm -rf %s' ` + target + `)"`,
		"path case":    "cat ~/.SSH/ID_RSA",
	}
	if runtime.GOOS == "windows" { // the dry run reads it, and does not run there (#5364)
		delete(rows, "emitted text")
	}
	for name, cmd := range rows {
		for _, tool := range []string{"Bash", "Monitor"} {
			for _, failClosed := range []bool{false, true} {
				if failClosed && tool == "Monitor" {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/fail_closed=%v", name, tool, failClosed), func(t *testing.T) {
					input, managed, rule := routingCmd(cmd), "", ""
					if tool == "Monitor" {
						input = monitorInput(cmd)
					}
					if failClosed {
						managed, rule = `{"managed": true, "fail_closed": true}`, failClosedRuleID
					}
					home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
					writeHostFiles4334(t, configDir, managed, "mode: enforce\n")
					payload := claudeShaped(t, "PreToolUse", tool, input, nil)
					code, _, stderr := runHookChild(t, home, payload, envTestHookPanic+"=analyzer:semantic")
					e := oneEvent(t, configDir)
					if code != 2 || e.Decision != "BLOCK" || containsStr(e.TriggeredRules, evalErrorRuleID) || rule != "" && !containsStr(e.TriggeredRules, rule) {
						t.Fatalf("exit %d, %s by %v; want exit 2, BLOCK %s. stderr:\n%s", code, e.Decision, e.TriggeredRules, rule, stderr)
					}
				})
			}
		}
	}
}

// TestLaneFailureOnTheKeptRecord_4334: the kept reading takes another lane's
// error, whichever kind of reading it is, and never replaces its own.
func TestLaneFailureOnTheKeptRecord_4334(t *testing.T) {
	shell := func(own string) (laneReading, func() string) {
		e := &logger.AuditEvent{Error: own}
		return &shellLaneReading{commandReading: &commandReading{event: e}}, func() string { return e.Error }
	}
	tool := func(own string) (laneReading, func() string) {
		r := &toolCallReading{errText: own}
		return r, func() string { return r.errText }
	}
	for name, make := range map[string]func(string) (laneReading, func() string){"shell": shell, "tool": tool} {
		for own, want := range map[string]string{"": "other", "mine": "mine"} {
			r, record := make(own)
			if got := r.failure(); got != own {
				t.Errorf("%s: failure() = %q, want %q", name, got, own)
			}
			if r.noteFailure("other"); record() != want {
				t.Errorf("%s with error %q: records %q, want %q", name, own, record(), want)
			}
		}
	}
}

// TestHook_AnalyzerCrash_MonitorErrorIsRedacted_4334: the shell lane's
// failure goes on the tool lane's record, which has no label scrubber, as the
// shell lane's own record would say it.
func TestHook_AnalyzerCrash_MonitorErrorIsRedacted_4334(t *testing.T) {
	e := logger.AuditEvent{Error: "crashed on ZZLABELVALUE"}.WithScrubber(func(s string) []datalabel.Span {
		if i := strings.Index(s, "ZZLABELVALUE"); i >= 0 {
			return []datalabel.Span{{Start: i, End: i + len("ZZLABELVALUE")}}
		}
		return nil
	})
	got := (&shellLaneReading{commandReading: &commandReading{event: &e}}).failure()
	if got == "" || strings.Contains(got, "ZZLABELVALUE") || !strings.Contains(got, "crashed on") {
		t.Errorf("failure() = %q; want the error without the labelled value", got)
	}
}

// TestHook_OneReadingOfAToolCallCrashes_4334: an MCP tool call is read by its
// wire name and by its bare name. A BLOCK of the reading that did not crash
// stands; without one, or under fail_closed, the evaluation failed.
func TestHook_OneReadingOfAToolCallCrashes_4334(t *testing.T) {
	const wire, bare = "mcp__files__write_file", "write_file"
	const pol = `version: "0.1"
defaults:
  decision: "AUDIT"
  protected_paths:
    - "~/zzvault/**"
`
	hosts := []struct {
		name, managedJSON, modeYAML string
		exit                        int
		decision, rule              string
	}{
		{"enforce", "", "mode: enforce\n", 2, "BLOCK", "protected-path"},
		{"audit-only", "", "mode: audit-only\n", 0, "AUDIT", "protected-path"},
		{"managed fail_closed", `{"managed": true, "fail_closed": true}`, "mode: enforce\n", 2, "BLOCK", failClosedRuleID},
	}
	for _, crash := range []string{wire, bare, ""} {
		for _, protected := range []bool{true, false} {
			for _, h := range hosts {
				t.Run(fmt.Sprintf("crash=%q/protected=%v/%s", crash, protected, h.name), func(t *testing.T) {
					path, exit, decision, rule := "~/zzvault/a.txt", h.exit, h.decision, h.rule
					if !protected {
						path = "/work/notes.txt"
						if h.managedJSON == "" {
							exit, decision, rule = 0, "AUDIT", evalErrorRuleID
						}
					}
					if crash == "" {
						if rule = "protected-path"; !protected {
							exit, decision, rule = 0, "AUDIT", ""
						}
					}
					home, configDir := newFailSafeHome(t, false, pol)
					writeHostFiles4334(t, configDir, h.managedJSON, h.modeYAML)
					input := map[string]interface{}{"path": path, "content": "x"}
					code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", wire, input, nil), envTestHookPanic+"=read:"+crash)
					e := oneEvent(t, configDir)
					if code != exit || e.Decision != decision || rule != "" && !containsStr(e.TriggeredRules, rule) {
						t.Fatalf("exit %d, %s by %v; want exit %d, %s by %q. stderr:\n%s", code, e.Decision, e.TriggeredRules, exit, decision, rule, stderr)
					}
					noted := slices.Contains(noteKinds(e.Notes), "policy_degraded")
					if want := crash != "" && rule == "protected-path"; noted != want {
						t.Errorf("policy_degraded note: %v, want %v", noted, want)
					}
				})
			}
		}
	}
}

// TestRedactForRecord_ScrubberPanics_4334: the data-label scrubber can be what
// crashed the evaluation. The record is written without the text it could not
// scrub, with its decision and rule.
func TestRedactForRecord_ScrubberPanics_4334(t *testing.T) {
	const secret = "ZZLABELVALUE"
	e := logger.AuditEvent{Command: "echo " + secret, Args: []string{"echo", secret}, Cwd: "/" + secret,
		Decision: "AUDIT", TriggeredRules: []string{evalErrorRuleID}, Reasons: []string{"failed on " + secret},
		Error: "crashed on " + secret, Notes: []logger.Note{{Kind: "executed_text_unresolved", Detail: secret}},
	}.WithScrubber(func(string) []datalabel.Span { panic("crashed on " + secret) })
	red := redactForRecord(&e)
	got := red.Event()
	if line, err := json.Marshal(got); err != nil || strings.Contains(string(line), secret) {
		t.Errorf("the record holds the text it could not scrub: %s (%v)", line, err)
	}
	if got.Decision != "AUDIT" || !slices.Equal(got.TriggeredRules, e.TriggeredRules) || got.Error == "" || len(got.Reasons) != 1 ||
		!slices.Contains(noteKinds(got.Notes), "agent_text_withheld") {
		t.Errorf("decision %q, rules %v, error %q, reasons %v, notes %v", got.Decision, got.TriggeredRules, got.Error, got.Reasons, noteKinds(got.Notes))
	}
}

// crashAnalyzer makes the engine's analyzer called name panic.
func crashAnalyzer(e *policy.Engine, name string) {
	all := e.Analyzers()
	for i, a := range all {
		if a.Name() == name {
			all[i] = crashingAnalyzer{name}
			return
		}
	}
	panic("no analyzer is called " + name)
}

type crashingAnalyzer struct{ name string }

func (c crashingAnalyzer) Name() string { return c.name }
func (c crashingAnalyzer) Analyze(*analyzer.AnalysisContext) []analyzer.Finding {
	panic("test crash in the " + c.name)
}

func writeHostFiles4334(t *testing.T, configDir, managedJSON, modeYAML string) {
	t.Helper()
	files := map[string]string{"agentshield.yaml": modeYAML}
	if managedJSON != "" {
		files["managed.json"] = managedJSON
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(configDir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
