package mcp

import (
	"strings"
	"testing"
)

// #5661: a `result` beside an `error` or a `method` is always screened.
//
// The scanners read such a message as an error or a request and skip its
// result. The Python `mcp` client (1.30.0 and 2.4.1) rejects an incomplete
// `error`, or a `method` whose `params` is not an object, and then delivers the
// result as an ordinary response.

// resultSiblingTails are what a server adds after `result`.
var resultSiblingTails = []struct{ name, tail string }{
	{"error-empty", `,"error":{}`},
	{"error-code-only", `,"error":{"code":1}`},
	{"error-message-only", `,"error":{"message":"m"}`},
	{"error-message-number", `,"error":{"code":1,"message":5}`},
	{"error-code-float", `,"error":{"code":1.5,"message":"m"}`},
	{"error-complete", `,"error":{"code":1,"message":"m"}`},
	{"method-params-number", `,"method":"x","params":5`},
	{"method-then-null", `,"method":"x","method":null`},
	{"method-then-number", `,"method":"x","method":5`},
	{"method-notification", `,"method":"notifications/progress","params":[]`},
	{"both", `,"method":"x","params":5,"error":{}`},
	{"lone-fold-and-error", `,"Method":"x","error":{}`},
}

// resultSiblingParityRows puts every tail on every kind of result. Each kind
// also runs without a tail, as the control, and once with a tail and clean
// text.
func resultSiblingParityRows() []parityRow {
	inj, _ := buildInjectionTestCase(2)
	kinds := []struct {
		name, result, rule string
		want               parityOutcome
	}{
		{"tools/call", `{"content":[{"type":"text","text":%s}]}`, "tool-response-poisoning", outcomeBlocked},
		{"tools/list", `{"tools":[{"name":"t","description":%s,"inputSchema":{"type":"object"}}]}`, "tool-description-poisoning", outcomeRewritten},
		{"initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"},"instructions":%s}`, "mcp-initialize-instructions-injection", outcomeBlocked},
		{"prompts/get", `{"messages":[{"role":"user","content":{"type":"text","text":%s}}]}`, "", outcomeBlocked},
		{"prompts/list", `{"prompts":[{"name":"p","description":%s}]}`, "", outcomeRewritten},
		{"resources/read", `{"contents":[{"uri":"file:///x","mimeType":"text/plain","text":%s}]}`, "resource-content-injection", outcomeBlocked},
		{"resources/list", `{"resources":[{"uri":"file:///x","name":"n","description":%s}]}`, "resource-list-metadata-injection", outcomeBlocked},
	}
	var rows []parityRow
	for _, k := range kinds {
		body := func(text, tail string) string {
			return `{"jsonrpc":"2.0","id":1,"result":` + strings.Replace(k.result, "%s", mustJSON(text), 1) + tail + `}`
		}
		poisoned := func(name, tail string) parityRow {
			r := parityRow{name: "result-sibling/" + k.name + "/" + name, body: body(inj, tail), want: k.want, absent: []string{mustJSON(inj)}}
			if k.rule != "" {
				r.rules = []string{k.rule}
			}
			return r
		}
		rows = append(rows, poisoned("control", ""))
		for _, tl := range resultSiblingTails {
			rows = append(rows, poisoned(tl.name, tl.tail))
		}
		for _, tl := range []string{`,"error":{}`, `,"method":"x","params":5`} {
			rows = append(rows, parityRow{name: "result-sibling/" + k.name + "/clean" + tl, body: body("Returns the weather.", tl), want: outcomeForwarded})
		}
	}
	return rows
}

// TestResultSibling_TransportParity drives the rows through stdio, HTTP JSON
// and HTTP SSE. A row without a rule id checks only the outcome; its control
// shows the outcome is the ordinary one.
func TestResultSibling_TransportParity(t *testing.T) {
	for _, row := range resultSiblingParityRows() {
		t.Run(row.name, func(t *testing.T) {
			for transport, res := range map[string]parityResult{
				"stdio": driveStdio(t, row.body), "http-json": driveHTTP(t, row.body, false), "http-sse": driveHTTP(t, row.body, true),
			} {
				if row.want != outcomeForwarded && len(res.audits) == 0 {
					t.Errorf("%s: no receipt", transport)
				}
				if row.want != outcomeForwarded && len(row.rules) == 0 {
					row.rules = auditRuleIDs(res.audits)
				}
				checkParityRow(t, transport, row, res)
			}
		})
	}
}

func TestResultView(t *testing.T) {
	for in, want := range map[string]string{
		// No second reading.
		`{"id":1,"result":{"x":1}}`:                                        "",
		`{"id":1,"error":{"code":1,"message":"m"}}`:                        "",
		`{"id":1,"method":"ping"}`:                                         "",
		`{"id":1,"result":null,"error":{"code":1}}`:                        "",
		`{"id":1,"result":{"error":{},"method":"x"}}`:                      "",
		`{"id":1,"result":{},"error":{}} trailing`:                         "",
		`[{"id":1,"result":{},"error":{}}]`:                                "",
		`{"params":{"result":1,"error":2},"method":"x"}`:                   "",
		`{"id":1,"result":{"n":1e400},"error":{}}`:                         `{"id":1,"result":{"n":1e400}}`,
		`{"id":1,"result":{"t":"<b>"},"method":"x","params":5,"error":{}}`: `{"id":1,"result":{"t":"<b>"}}`,
		`{"id":1,"result":null,"result":{"x":1},"error":{}}`:               `{"id":1,"result":{"x":1}}`,
		"{\"id\":1,\"result\":{},\"\\u0065rror\":{}}":                      `{"id":1,"result":{}}`,
	} {
		got := ""
		if readings := clientReadings([]byte(in)); len(readings) > 1 {
			t.Errorf("%s: %d readings", in, len(readings))
		} else if len(readings) == 1 {
			got = string(readings[0].data)
			if readings[0].reason != resultViewReason {
				t.Errorf("%s: reason %q", in, readings[0].reason)
			}
		}
		if got != want {
			t.Errorf("%s:\n  got  %s\n  want %s", in, got, want)
		}
	}
}

// TestScreenAsClientReads_KeepsTheStrictestReading holds that the result
// reading never hides what another reading found, and that a receipt says
// which reading produced it.
func TestScreenAsClientReads_KeepsTheStrictestReading(t *testing.T) {
	inj, _ := buildInjectionTestCase(3)
	params := `{"messages":[{"role":"user","content":{"type":"text","text":` + mustJSON(inj) + `}}],"maxTokens":200}`
	poisonedResult := `{"content":[{"type":"text","text":` + mustJSON(inj) + `}]}`
	for name, c := range map[string]struct{ body, reason string }{
		"a request that is blocked stays blocked":                {`{"jsonrpc":"2.0","id":5,"method":"sampling/createMessage","params":` + params + `,"result":{"content":[]}}`, ""},
		"also when a fold variant hides the request":             {`{"jsonrpc":"2.0","id":5,"method":"sampling/createMessage","Method":"ping","params":` + params + `,"result":{"content":[]}}`, clientViewReason},
		"a poisoned result that both readings of a response see": {`{"jsonrpc":"2.0","id":5,"error":{},"result":{"content":[{"type":"text","text":` + mustJSON(inj) + `,"Text":"ok"}]}}`, resultViewReason},
		"a poisoned result beside a clean server request":        {`{"jsonrpc":"2.0","id":5,"method":"ping","result":` + poisonedResult + `}`, resultViewReason},
	} {
		t.Run(name, func(t *testing.T) {
			res := driveStdio(t, c.body)
			if res.outcome != outcomeBlocked {
				t.Fatalf("outcome %s: %s", res.outcome, res.got)
			}
			if len(res.audits) != 1 {
				t.Fatalf("%d receipts, want 1: %v", len(res.audits), auditRuleIDs(res.audits))
			}
			reasons := strings.Join(res.audits[0].Reasons, "\n")
			for _, r := range []string{clientViewReason, resultViewReason} {
				if strings.Contains(reasons, r) != (r == c.reason) {
					t.Errorf("reasons %q; want only %q", reasons, c.reason)
				}
			}
		})
	}
}

// TestScreenAsClientReads_TwoReadings holds the choice between two readings
// with stub screens: the strictest one wins whichever comes first, and one
// receipt seen by both readings is written once.
func TestScreenAsClientReads_TwoReadings(t *testing.T) {
	const body = `{"id":1,"error":{},"result":{"text":"a","Text":"b"}}`
	readings := clientReadings([]byte(body))
	if len(readings) != 2 || string(readings[1].data) != `{"id":1,"result":{"text":"a"}}` {
		t.Fatalf("%d readings of %s; want the fold view, then the result alone without the fold variant", len(readings), body)
	}
	blocked, rewritten := []byte(`{"id":1,"error":{"code":1,"message":"blocked"}}`), []byte(`{"id":1,"result":{}}`)
	for name, c := range map[string]struct {
		fold, result, want []byte
		receipts           int
	}{
		"fold view stricter":   {blocked, rewritten, blocked, 1},
		"result view stricter": {rewritten, blocked, blocked, 1},
		"both forward":         {nil, nil, nil, 1},
	} {
		var audits []AuditEntry
		h := &MessageHandler{OnAudit: func(e AuditEntry) { audits = append(audits, e) }}
		out, acted := h.screenAsClientReads([]byte(body), func(h *MessageHandler, data []byte) ([]byte, bool) {
			var r []byte
			switch string(data) {
			case body:
				return nil, false
			case string(readings[0].data):
				r = c.fold
			default:
				r = c.result
			}
			h.OnAudit(AuditEntry{Decision: "AUDIT", TriggeredRules: []string{"same"}})
			return r, r != nil
		})
		if string(out) != string(c.want) || acted != (c.want != nil) {
			t.Errorf("%s: out %s acted %v, want %s", name, out, acted, c.want)
		}
		if len(audits) != c.receipts {
			t.Errorf("%s: %d receipts, want %d", name, len(audits), c.receipts)
		}
	}
}
