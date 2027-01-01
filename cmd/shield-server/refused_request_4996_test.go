package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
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
	req, err := decodeEvaluateRequest(strings.NewReader(`{"tool_name":"t","arguments":{"a":5,"b":[1.5,1e400],"c":{"d":7}}}`), false)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := req.Arguments["b"].([]interface{})
	inner, _ := req.Arguments["c"].(map[string]interface{})
	if req.Arguments["a"] != float64(5) || len(list) != 2 || list[0] != 1.5 || list[1] != "1e400" || inner["d"] != float64(7) {
		t.Errorf("arguments = %#v; want float64 values, and the one that does not fit as text", req.Arguments)
	}
}

// refusedRequests are the kinds of request the server cannot evaluate, with the
// session id it still reads from each.
func refusedRequests() map[string]refusedRequest {
	return map[string]refusedRequest{
		"not JSON":              {[]byte("{not json"), nil},
		"NaN":                   {readWithExtra("NaN"), nil},
		"over 4 MB":             {readWithExtra(`"` + strings.Repeat("a", 5<<20) + `"`), nil},
		"wrong type":            {[]byte(`{"command":5,"session_id":"typed"}`), "typed"},
		"command and tool_name": {[]byte(`{"command":"ls","tool_name":"read_file","session_id":"both"}`), "both"},
		"incomplete route":      {[]byte(`{"command":"ls","session_id":"route","route":{"harness":"claude-code"}}`), "route"},
	}
}

type refusedRequest struct {
	body    []byte
	session interface{}
}

// Every refusal leaves exactly one record, with what was read before the error.
func TestEvaluate_ARefusedRequestIsRecorded(t *testing.T) {
	ts, logPath := newModeServer(t, "enforce", "")
	for name, c := range refusedRequests() {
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

// newManagedServer is newModeServer on a host whose managed.json holds managed.
func newManagedServer(t *testing.T, mode, managed string) (*httptest.Server, string) {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".agentshield")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "managed.json"), []byte(managed), 0o600); err != nil {
		t.Fatal(err)
	}
	testhome.Set(t, home)
	ts, _ := newModeServer(t, mode, "")
	return ts, filepath.Join(dir, "audit.jsonl") // a managed host ignores a log override
}

const failClosedHost = `{"managed":true,"fail_closed":true}`

// wantFailClosedRecord checks the last record: the hook's fail-safe BLOCK.
func wantFailClosedRecord(t *testing.T, label, logPath string) {
	t.Helper()
	rec := lastAuditRecord(t, logPath)
	rules, _ := rec["triggered_rules"].([]interface{})
	if rec["decision"] != "BLOCK" || rec["mode"] != "managed" || len(rules) != 1 || rules[0] != "enterprise-fail-closed" ||
		rec["taxonomy"] != nil || rec["original_decision"] != nil {
		t.Errorf("%s: record %v, want the fail_closed BLOCK with no taxonomy node", label, rec)
	}
}

// ADR-073: a server under fail_closed answers a request it cannot evaluate with
// a verdict, in audit-only mode too, as the hook does.
func TestEvaluate_UnderFailClosedARefusedRequestIsABlock(t *testing.T) {
	for name, c := range map[string]struct{ mode, managed string }{
		"enforce":              {"enforce", failClosedHost},
		"audit-only":           {"audit-only", failClosedHost},
		"unreadable enrolment": {"enforce", "{"},
	} {
		t.Run(name, func(t *testing.T) {
			ts, logPath := newManagedServer(t, c.mode, c.managed)
			for kind, r := range refusedRequests() {
				before := auditLines(t, logPath)
				resp, err := http.Post(ts.URL+"/v1/evaluate", "application/json", bytes.NewReader(r.body))
				if err != nil {
					t.Fatalf("%s: %v", kind, err)
				}
				var got evaluateResponse
				err = json.NewDecoder(resp.Body).Decode(&got)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK || got.Decision != "BLOCK" || len(got.Rules) != 1 || got.Rules[0] != "enterprise-fail-closed" {
					t.Errorf("%s: status %d, %+v (%v); want 200 and the fail_closed BLOCK", kind, resp.StatusCode, got, err)
				}
				if n := auditLines(t, logPath) - before; n != 1 {
					t.Errorf("%s: %d records, want 1", kind, n)
					continue
				}
				wantFailClosedRecord(t, kind, logPath)
				if rec := lastAuditRecord(t, logPath); rec["session_id"] != r.session {
					t.Errorf("%s: session_id %v, want %v", kind, rec["session_id"], r.session)
				}
			}
			// Control: a request it can read is evaluated as ever.
			if code, got := postEval(t, ts, evaluateRequest{Command: "ls -la"}); code != http.StatusOK || got.Decision == "BLOCK" {
				t.Errorf("control: status %d, %+v; want an ordinary verdict", code, got)
			}
		})
	}
}

// Data after the request is ignored, as it always was, unless fail_closed asks
// for a request the server can read whole. A last newline is not data.
func TestEvaluate_DataAfterTheRequest(t *testing.T) {
	for managed, want := range map[string]string{`{"managed":true}`: "", failClosedHost: "enterprise-fail-closed"} {
		ts, _ := newManagedServer(t, "enforce", managed)
		for _, body := range []string{`{"command":"ls -la"} x`, `{"command":"ls -la"}{"command":"ls"}`, `{"tool_name":"t","arguments":{"a":1e400}} x`, "{\"command\":\"ls -la\"}\r\n"} {
			wantRule := want
			if strings.HasSuffix(body, "\n") {
				wantRule = ""
			}
			resp, err := http.Post(ts.URL+"/v1/evaluate", "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var got evaluateResponse
			err = json.NewDecoder(resp.Body).Decode(&got)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || (got.Decision == "BLOCK") != (wantRule != "") || strings.Join(got.Rules, ",") != wantRule && wantRule != "" {
				t.Errorf("%s, body %q: status %d, %s %v (%v), want rule %q", managed, body, resp.StatusCode, got.Decision, got.Rules, err, wantRule)
			}
		}
	}
}

// A managed host without fail_closed stops only what is past the chain bound,
// so a refused request stays a 400 there.
func TestEvaluate_ManagedWithoutFailClosedStillRefuses(t *testing.T) {
	ts, logPath := newManagedServer(t, "enforce", `{"managed":true}`)
	if code := postRaw(t, ts.URL, []byte("{not json")); code != http.StatusBadRequest || lastAuditRecord(t, logPath)["decision"] != "AUDIT" {
		t.Errorf("status %d, record %v; want 400 and AUDIT", code, lastAuditRecord(t, logPath)["decision"])
	}
}

// A client that is gone before it has sent its request gets no BLOCK, so the
// record must not claim one.
func TestEvaluate_UnderFailClosedAnAbandonedRequestIsNotRecordedAsABlock(t *testing.T) {
	ts, logPath := newManagedServer(t, "enforce", failClosedHost)
	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("POST /v1/evaluate HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{\"command\":")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	for deadline := time.Now().Add(10 * time.Second); auditLines(t, logPath) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no record of the abandoned request")
		}
	}
	if rec := lastAuditRecord(t, logPath); rec["decision"] != "AUDIT" {
		t.Errorf("record %v, want AUDIT: nobody was left to stop", rec)
	}
}

// bigCallSizes are both past the 4 MB limit. The second is also past what the
// sockets buffer, so a server that answers without reading it breaks the
// client's connection and the answer is lost.
var bigCallSizes = []int{5 << 20, 16 << 20}

// patient is a client's environment with a timeout that outlasts a busy CI
// machine: these tests are about the answer, not about a client that gives up.
func patient(url string, extra ...string) map[string]string {
	env := map[string]string{"AGENTSHIELD_SERVER_URL": url, "AGENTSHIELD_REMOTE_TIMEOUT_SECONDS": "60"}
	for i := 0; i+1 < len(extra); i += 2 {
		env[extra[i]] = extra[i+1]
	}
	return env
}

// A client needs no setting and no change: the same scripts as before stop the
// call when the server is under fail_closed. Without it they let the call run,
// unless their own fail-closed setting is on, and then the record stays AUDIT,
// because the server does not know what its client does.
func TestRemoteHooks_ARefusedCallStopsOnlyUnderFailClosed(t *testing.T) {
	script, err := filepath.Abs(clientScript)
	if err != nil {
		t.Fatal(err)
	}
	clients := map[string]func(*testing.T, map[string]string, []byte) (int, string, string){
		"python": func(t *testing.T, env map[string]string, in []byte) (int, string, string) {
			return runClientProcess(t, []string{python3(t), script}, env, in)
		},
		"powershell": func(t *testing.T, env map[string]string, in []byte) (int, string, string) {
			return runPwshClient(t, env, in)
		},
	}
	for name, run := range clients {
		t.Run(name, func(t *testing.T) {
			if name == "powershell" {
				pwshBin(t)
			}
			plain, plainLog := newModeServer(t, "enforce", "")
			closed, closedLog := newManagedServer(t, "enforce", failClosedHost)
			for _, c := range []struct {
				tool, before, after string
				size                int
			}{
				{"mcp__fs__get_note", `{"name":"n","pad":"`, `"}`, bigCallSizes[0]},
				{"Bash", `{"command":"echo `, `"}`, bigCallSizes[1]},
			} {
				tool, size, input := c.tool, c.size, c.before+strings.Repeat("a", c.size)+c.after
				in := []byte(`{"hook_event_name":"PreToolUse","session_id":"big","tool_name":"` + tool + `","tool_input":` + input + `}`)

				code, stdout, stderr := run(t, patient(closed.URL), in)
				if code != 2 || !strings.Contains(stderr, "enterprise-fail-closed") {
					t.Errorf("%s, %d bytes, server under fail_closed: exit %d, want 2 with the rule\n%.300s%.300s", tool, size, code, stdout, stderr)
				}
				wantFailClosedRecord(t, tool, closedLog)

				code, _, stderr = run(t, patient(plain.URL), in)
				if code != 0 || !strings.Contains(stderr, "fail open") || lastAuditRecord(t, plainLog)["decision"] != "AUDIT" {
					t.Errorf("%s, %d bytes, no fail_closed: exit %d, want 0 with a warning and an AUDIT record\n%.300s", tool, size, code, stderr)
				}

				code, _, _ = run(t, patient(plain.URL, "AGENTSHIELD_REMOTE_FAIL_CLOSED", "1"), in)
				if code != 2 || lastAuditRecord(t, plainLog)["decision"] != "AUDIT" {
					t.Errorf("%s, %d bytes, the client's own setting: exit %d, want 2 and an AUDIT record", tool, size, code)
				}
			}
		})
	}
}
