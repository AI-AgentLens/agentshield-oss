package main

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #4996: a request the server could not read got a 400 and no record, and the
// thin clients let that call run.

// oddNumbers are JSON values a float64 cannot hold. Python's parser accepts all
// of them; the last two are not JSON, so only a client can repair them.
var oddNumbers = []struct {
	name, literal string
	validJSON     bool
}{
	{"control", "1", true},
	{"too large", "1e400", true},
	{"negative too large", "-1e400", true},
	{"400-digit integer", strings.Repeat("9", 400), true},
	{"5000-digit integer", strings.Repeat("9", 5000), true},
	{"nested", `{"a":[1,{"b":1e400}]}`, true},
	{"NaN", "NaN", false},
	{"Infinity", "Infinity", false},
}

func readWithExtra(literal string) []byte {
	path := mustJSONString(credentialPath())
	return []byte(`{"tool_name":"read_file","session_id":"odd","arguments":{"path":` + path + `,"extra":` + literal + `}}`)
}

func mustJSONString(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func auditLines(t *testing.T, logPath string) int {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return bytes.Count(data, []byte("\n"))
}

func postRaw(t *testing.T, url string, body []byte) int {
	t.Helper()
	resp, err := http.Post(url+"/v1/evaluate", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestEvaluate_ANumberTooLargeDoesNotStopTheEvaluation(t *testing.T) {
	ts, logPath := newModeServer(t, "enforce", "")
	for _, n := range oddNumbers {
		if !n.validJSON {
			continue
		}
		if code := postRaw(t, ts.URL, readWithExtra(n.literal)); code != http.StatusOK {
			t.Errorf("%s: status %d, want 200", n.name, code)
			continue
		}
		if rec := lastAuditRecord(t, logPath); rec["decision"] != "BLOCK" || rec["tool_name"] != "read_file" {
			t.Errorf("%s: recorded %v on %v, want BLOCK on read_file", n.name, rec["decision"], rec["tool_name"])
		}
	}
}

func TestNumbersThatFit_KeepsOrdinaryNumbersAsTheyWere(t *testing.T) {
	req, err := decodeEvaluateRequest(strings.NewReader(`{"tool_name":"t","arguments":{"a":5,"b":[1.5,1e400],"c":{"d":7}}}`))
	if err != nil {
		t.Fatal(err)
	}
	list, _ := req.Arguments["b"].([]interface{})
	inner, _ := req.Arguments["c"].(map[string]interface{})
	if req.Arguments["a"] != float64(5) || len(list) != 2 || list[0] != 1.5 || list[1] != "1e400" || inner["d"] != float64(7) {
		t.Errorf("arguments = %#v; want float64 values, and the one that does not fit as text", req.Arguments)
	}
}

// Every refusal leaves exactly one record, with what was read before the error.
func TestEvaluate_ARefusedRequestIsRecorded(t *testing.T) {
	ts, logPath := newModeServer(t, "enforce", "")
	for name, c := range map[string]struct {
		body    []byte
		session interface{}
	}{
		"not JSON":              {[]byte("{not json"), nil},
		"NaN":                   {readWithExtra("NaN"), nil},
		"over 4 MB":             {readWithExtra(`"` + strings.Repeat("a", 5<<20) + `"`), nil},
		"wrong type":            {[]byte(`{"command":5,"session_id":"typed"}`), "typed"},
		"command and tool_name": {[]byte(`{"command":"ls","tool_name":"read_file","session_id":"both"}`), "both"},
		"incomplete route":      {[]byte(`{"command":"ls","session_id":"route","route":{"harness":"claude-code"}}`), "route"},
	} {
		before := auditLines(t, logPath)
		if code := postRaw(t, ts.URL, c.body); code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, code)
			continue
		}
		if got := auditLines(t, logPath) - before; got != 1 {
			t.Errorf("%s: %d records, want 1", name, got)
			continue
		}
		rec := lastAuditRecord(t, logPath)
		rules, _ := rec["triggered_rules"].([]interface{})
		refs, _ := rec["taxonomy"].([]interface{})
		if rec["decision"] != "AUDIT" || len(rules) != 1 || rules[0] != "mcp-extract-fail-open" ||
			len(refs) != 1 || refs[0] != "unauthorized-execution/agentic-attacks/security-mediator-parse-fail-open" {
			t.Errorf("%s: record %v", name, rec)
		}
		if rec["session_id"] != c.session {
			t.Errorf("%s: session_id %v, want %v", name, rec["session_id"], c.session)
		}
	}
}

func TestRemoteHooks_AnOddNumberDoesNotSkipTheCheck(t *testing.T) {
	payload := func(literal string) []byte {
		return []byte(`{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"mcp__fs__read_file","tool_input":{"path":` +
			mustJSONString(credentialPath()) + `,"extra":` + literal + `}}`)
	}
	t.Run("python", func(t *testing.T) {
		script, err := filepath.Abs(clientScript)
		if err != nil {
			t.Fatal(err)
		}
		py := python3(t)
		ts, logPath := newModeServer(t, "enforce", "")
		for _, n := range oddNumbers {
			code, _, stderr := runClientProcess(t, []string{py, script}, map[string]string{"AGENTSHIELD_SERVER_URL": ts.URL}, payload(n.literal))
			if code != 2 || lastAuditRecord(t, logPath)["decision"] != "BLOCK" {
				t.Errorf("%s: exit %d, want 2 and a BLOCK record\n%s", n.name, code, stderr)
			}
		}
	})
	t.Run("powershell", func(t *testing.T) {
		pwshBin(t)
		ts, logPath := newModeServer(t, "enforce", "")
		for _, n := range oddNumbers {
			// PowerShell's own parser refuses these before anything is sent, so
			// the call runs with a warning, as on any input it cannot read. No
			// harness is known to send one: JavaScript cannot write them.
			refused := !n.validJSON || strings.HasSuffix(n.name, "-digit integer")
			before := auditLines(t, logPath)
			code, stdout, stderr := runPwshClient(t, map[string]string{"AGENTSHIELD_SERVER_URL": ts.URL}, payload(n.literal))
			records := auditLines(t, logPath) - before
			if refused {
				if code == 0 && records == 0 && !strings.Contains(stderr, "could not parse hook input") {
					t.Errorf("%s: passed without a warning: %s", n.name, stderr)
				}
				continue
			}
			if code != 2 || records != 1 || lastAuditRecord(t, logPath)["decision"] != "BLOCK" {
				t.Errorf("%s: exit %d with %d records, want 2 and one BLOCK\n%s%s", n.name, code, records, stdout, stderr)
			}
		}
	})
}
