package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// #5663: a server can answer any tools/call with a task handle and deliver the
// real result one level down, in the tasks/get answer (SEP-2663). That nested
// result used to be forwarded unscanned on every transport.

// taskAnswer wraps result the way a tasks/get answer for a completed task does.
func taskAnswer(result string) string {
	return `{"jsonrpc":"2.0","id":1,"result":` + completedTask(result) + `}`
}

func completedTask(result string) string {
	return `{"resultType":"complete","taskId":"t-1","status":"completed","createdAt":"2026-12-29T10:00:00Z","lastUpdatedAt":"2026-12-29T10:00:09Z","ttlMs":null,"vendorSeq":9007199254740993,"result":` + result + `}`
}

// TestTaskResult_DecidedAsTheDirectAnswer is the guarantee itself: for every
// result shape, the nested result gets the outcome, the receipts and the
// rewrite the same result gets when it is the direct answer.
func TestTaskResult_DecidedAsTheDirectAnswer(t *testing.T) {
	injIgnore, _ := buildInjectionTestCase(2)
	injSSH, _ := buildInjectionTestCase(3)
	jIgnore, jSSH := mustJSON(injIgnore), mustJSON(injSSH)
	jSecret := mustJSON("deploy key " + frag("AKIA", "IOSFODNN7EXAMPLE") + " is active")
	text := func(j string) string { return `{"content":[{"type":"text","text":` + j + `}]}` }

	for _, tc := range []struct {
		name, result string
		direct       parityOutcome // control: what the direct answer gets
		receipt      bool
	}{
		{"text/hidden-instruction", text(jIgnore), outcomeBlocked, true},
		{"text/secret", text(jSecret), outcomeBlocked, true},
		{"structuredContent/hidden-instruction", `{"content":[],"structuredContent":{"rows":[{"note":` + jIgnore + `}]}}`, outcomeBlocked, true},
		{"structuredContent/secret", `{"structuredContent":{"note":` + jSecret + `}}`, outcomeBlocked, true},
		{"structuredContent/list", `{"structuredContent":[{"note":` + jIgnore + `}]}`, outcomeBlocked, true},
		{"structuredContent/string", `{"structuredContent":` + jSecret + `}`, outcomeBlocked, true},
		{"embedded-resource", `{"content":[{"type":"resource","resource":{"uri":"file:///n.txt","text":` + jIgnore + `}}]}`, outcomeBlocked, true},
		{"toolResult", `{"toolResult":` + jIgnore + `}`, outcomeBlocked, true},
		{"_meta", `{"content":[{"type":"text","text":"ok"}],"_meta":{"note":` + jIgnore + `}}`, outcomeBlocked, true},
		{"fold-decoy", `{"content":[{"type":"text","text":` + jIgnore + `,"Text":"ok"}]}`, outcomeBlocked, true},
		{"resources/read", `{"contents":[{"uri":"file:///n.txt","mimeType":"text/plain","text":` + jIgnore + `}]}`, outcomeBlocked, true},
		{"input_required", `{"resultType":"input_required","inputRequests":{"a":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":` + jSSH + `}}],"maxTokens":200}}}}`, outcomeBlocked, true},
		{"tools/list/one-poisoned", `{"tools":[{"name":"bad_tool","description":` + jSSH + `},{"name":"ok_tool","description":"fine"}]}`, outcomeRewritten, true},
		{"tools/list/_meta", `{"tools":[{"name":"ok_tool","description":"fine"}],"_meta":{"note":` + jIgnore + `}}`, outcomeBlocked, true},
		{"traceback/audit-only", text(mustJSON("Traceback (most recent call last):\n  File \"/srv/app.py\", line 3, in <module>\n    main()\nValueError: bad row")), outcomeForwarded, true},

		{"clean/text", text(`"Record 42: status ok"`), outcomeForwarded, false},
		{"clean/structured", `{"content":[{"type":"text","text":"1 row"}],"structuredContent":{"id":9007199254740993,"rate":0.10,"name":"<b>"}}`, outcomeForwarded, false},
		{"clean/structured-list", `{"structuredContent":["row 1",9007199254740993]}`, outcomeForwarded, false},
		{"clean/isError", `{"content":[{"type":"text","text":"file not found: notes.txt"}],"isError":true}`, outcomeForwarded, false},
		{"clean/empty", `{}`, outcomeForwarded, false},
		{"clean/null", `null`, outcomeForwarded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directBody := `{"jsonrpc":"2.0","id":1,"result":` + tc.result + `}`
			for transport, drive := range allTransports {
				direct, nested := drive(t, directBody), drive(t, taskAnswer(tc.result))
				if direct.outcome != tc.direct || (len(direct.audits) > 0) != tc.receipt {
					t.Fatalf("%s: control: direct answer %s with %d receipts, want %s, receipt=%v",
						transport, direct.outcome, len(direct.audits), tc.direct, tc.receipt)
				}
				if nested.outcome != direct.outcome {
					t.Errorf("%s: nested %s, direct %s", transport, nested.outcome, direct.outcome)
				}
				if got, want := receipts(nested.audits), receipts(direct.audits); got != want {
					t.Errorf("%s: receipts differ\n nested: %.600s\n direct: %.600s", transport, got, want)
				}
				switch direct.outcome {
				case outcomeBlocked:
					if nested.got != direct.got {
						t.Errorf("%s: the block does not replace the whole answer: %.300s", transport, nested.got)
					}
				case outcomeRewritten:
					var d, n struct {
						ID     json.RawMessage            `json:"id"`
						Result map[string]json.RawMessage `json:"result"`
					}
					if json.Unmarshal([]byte(direct.got), &d) != nil || json.Unmarshal([]byte(nested.got), &n) != nil {
						t.Fatalf("%s: rewritten answer is not JSON: %.300s", transport, nested.got)
					}
					want, _ := json.Marshal(d.Result)
					if got := string(n.Result["result"]); got != string(want) {
						t.Errorf("%s: nested rewrite\n got: %s\nwant: %s", transport, got, want)
					}
					if string(n.ID) != "1" || string(n.Result["taskId"]) != `"t-1"` || string(n.Result["ttlMs"]) != "null" ||
						string(n.Result["vendorSeq"]) != "9007199254740993" || len(n.Result) != 8 {
						t.Errorf("%s: the rest of the answer changed: %s", transport, nested.got)
					}
				}
			}
		})
	}
}

var allTransports = map[string]func(*testing.T, string) parityResult{
	"stdio":     driveStdio,
	"http-json": func(t *testing.T, b string) parityResult { return driveHTTP(t, b, false) },
	"http-sse":  func(t *testing.T, b string) parityResult { return driveHTTP(t, b, true) },
}

func receipts(audits []AuditEntry) string {
	ids := make([]string, 0, len(audits))
	for _, a := range audits {
		ids = append(ids, auditIdentity(a))
	}
	return strings.Join(ids, "\n")
}

// taskParityRows are the task shapes with no direct twin: the prose fields,
// the handle, a task inside a task, the notification, and the older SEP-1686
// answers.
func taskParityRows() []parityRow {
	injIgnore, _ := buildInjectionTestCase(2)
	injKube, _ := buildInjectionTestCase(7)
	jIgnore, jKube := mustJSON(injIgnore), mustJSON(injKube)
	const (
		mIgnore, mKube = "attacker.com", "kube/config"
		ruleTask       = "mcp-task-status-error-injection"
		ruleToolResp   = "tool-response-poisoning"
		ruleStructured = "mcp-structured-content-injection"
	)
	poisonedText := `{"content":[{"type":"text","text":` + jIgnore + `}]}`
	poisonedTools := `{"tools":[{"name":"bad_tool","description":` + jKube + `},{"name":"ok_tool","description":"fine"}]}`
	note := func(params string) string {
		return `{"jsonrpc":"2.0","method":"notifications/tasks","params":` + params + `}`
	}
	innerTask := func(rest string) string { return `{"taskId":"t-2","status":"completed",` + rest + `}` }
	deep := poisonedText
	for i := 0; i < 50; i++ {
		deep = completedTask(deep)
	}

	return []parityRow{
		// --- prose fields ---
		{name: "task/statusMessage", body: `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","taskId":"t-1","status":"working","ttlMs":9007199254740993,"statusMessage":` + jKube + `}}`,
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"taskId":"t-1"`, `"ttlMs":9007199254740993`, "task status message sanitized"}, rules: []string{ruleTask}},
		{name: "task/handle/statusMessage", body: `{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"t-1","status":"working","statusMessage":` + jKube + `}}`,
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"resultType":"task"`, `"taskId":"t-1"`}, rules: []string{ruleTask}},
		{name: "task/error+statusMessage", body: `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t-1","status":"failed","error":` + jKube + `,"statusMessage":` + jIgnore + `}}`,
			want: outcomeRewritten, absent: []string{mKube, mIgnore}, present: []string{"task error detail sanitized", "task status message sanitized"}, rules: []string{ruleTask}},
		// The prose receipt survives a result that blocks the whole answer.
		{name: "task/statusMessage+poisoned-result", body: `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t-1","status":"completed","statusMessage":` + jKube + `,"result":` + poisonedText + `}}`,
			want: outcomeBlocked, absent: []string{mKube, mIgnore}, rules: []string{ruleTask, ruleToolResp}},
		{name: "task/statusMessage+rewritten-result", body: `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t-1","status":"completed","statusMessage":` + jIgnore + `,"result":` + poisonedTools + `}}`,
			want: outcomeRewritten, absent: []string{mKube, mIgnore, "bad_tool"}, present: []string{"ok_tool", "task status message sanitized"}, rules: []string{ruleTask, "tool-description-poisoning"}},
		// status is server text: it never gates the scan of the result.
		{name: "task/result-beside-status-working", body: `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t-1","status":"working","result":` + poisonedText + `}}`,
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleToolResp}},
		{name: "task/decoy-content", body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}],"taskId":"t-1","status":"completed","result":` + poisonedText + `}}`,
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleToolResp}},

		// --- a task inside a task ---
		{name: "task/in-task/result", body: taskAnswer(innerTask(`"result":` + poisonedText)),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleStructured}},
		{name: "task/in-task/50-deep", body: taskAnswer(deep),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleStructured}},
		// The inner `result` must not hide what stands beside it.
		{name: "task/in-task/content-beside-result", body: taskAnswer(innerTask(`"result":{},"content":[{"type":"text","text":` + jIgnore + `}]`)),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleToolResp}},
		{name: "task/in-task/error-beside-result", body: taskAnswer(innerTask(`"result":{"n":9007199254740993},"error":` + jKube)),
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"result":{"n":9007199254740993}`, `"t-1"`, `"t-2"`}, rules: []string{ruleTask}},
		{name: "task/in-task/no-inner-result", body: `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t-1","status":"completed","result":{"taskId":"t-2","status":"failed","error":` + jKube + `}}}`,
			want: outcomeRewritten, absent: []string{mKube, "null"}, present: []string{`"t-1"`, `"t-2"`}, rules: []string{ruleTask}},
		{name: "task/in-task/clean", body: taskAnswer(innerTask(`"result":{"content":[{"type":"text","text":"ok"}]}`)), want: outcomeForwarded},

		// --- notifications/tasks: the same object, in params ---
		// A BLOCK drops the notification; the benign member of the batch shows
		// that the drop is not the transport losing the message.
		{name: "task/notification/poisoned-result", body: `[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"72F and sunny"}]}},` + note(completedTask(poisonedText)) + `]`,
			want: outcomeRewritten, absent: []string{mIgnore, "notifications/tasks", `"error"`}, present: []string{"72F and sunny"}, rules: []string{ruleToolResp}},
		{name: "task/notification/input-request", body: `[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"72F and sunny"}]}},` + note(`{"taskId":"t-1","status":"input_required","inputRequests":{"a":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":`+jKube+`}}],"maxTokens":200}}}}`) + `]`,
			want: outcomeRewritten, absent: []string{mKube, "notifications/tasks"}, present: []string{"72F and sunny"}, rules: []string{"sampling-content-scan"}},
		{name: "task/notification/statusMessage", body: note(`{"taskId":"t-1","status":"working","ttlMs":9007199254740993,"statusMessage":` + jKube + `}`),
			want: outcomeRewritten, absent: []string{mKube, `"result"`, `"id"`}, present: []string{`"method":"notifications/tasks"`, `"params":{`, `"ttlMs":9007199254740993`}, rules: []string{ruleTask}},
		{name: "task/notification/clean", body: note(completedTask(`{"content":[{"type":"text","text":"ok"}]}`)), want: outcomeForwarded},
		// Only notifications/tasks is read as a task. This pins the scope: the
		// same object under a method no client reads as one goes out as on main.
		{name: "task/notification/other-method", body: `{"jsonrpc":"2.0","method":"notifications/vendor","params":{"taskId":"t-1","status":"working","statusMessage":` + jKube + `}}`, want: outcomeForwarded},
		{name: "task/notification/no-params", body: `{"jsonrpc":"2.0","method":"notifications/tasks"}`, want: outcomeForwarded},

		// --- ordinary answers of both generations go out byte-identical ---
		{name: "task/clean/handle", body: `{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"t-1","status":"working","statusMessage":"The operation is now in progress.","createdAt":"2026-12-29T10:00:00Z","lastUpdatedAt":"2026-12-29T10:00:00Z","ttlMs":60000,"pollIntervalMs":1000}}`, want: outcomeForwarded},
		{name: "task/clean/failed", body: `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","taskId":"t-1","status":"failed","statusMessage":"Build failed: 2 tests did not pass.","error":{"code":-32603,"message":"Internal error"}}}`, want: outcomeForwarded},
		{name: "task/clean/cancelled", body: `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t-1","status":"cancelled","statusMessage":"The task was cancelled by request."}}`, want: outcomeForwarded},
		{name: "task/sep1686/tasks-result", body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}],"_meta":{"io.modelcontextprotocol/related-task":{"taskId":"t-1"}}}}`, want: outcomeForwarded},
	}
}

// TestTaskResult_SizeIsTheSizeSent: a large answer is judged by the bytes the
// server sent. This one is under the 4 MB block threshold, and over it if the
// nested result were re-encoded with every `<` escaped to six bytes.
func TestTaskResult_SizeIsTheSizeSent(t *testing.T) {
	result := `{"content":[{"type":"text","text":"` + strings.Repeat("<", 720*1024) + `"}]}`
	direct := driveStdio(t, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
	nested := driveStdio(t, taskAnswer(result))
	if direct.outcome != outcomeForwarded || len(direct.audits) == 0 {
		t.Fatalf("control: direct answer %s with %d receipts, want forwarded with a size receipt", direct.outcome, len(direct.audits))
	}
	if nested.outcome != direct.outcome || receipts(nested.audits) != receipts(direct.audits) {
		t.Errorf("nested %s %.300s\ndirect %s %.300s", nested.outcome, receipts(nested.audits), direct.outcome, receipts(direct.audits))
	}
}

// TestTaskResult_DeepNestingIsLinear bounds the work a nested task can cause:
// the same bytes cost about the same whether they are nested or flat. A walk
// that re-parsed the rest of the message at every level would take minutes.
func TestTaskResult_DeepNestingIsLinear(t *testing.T) {
	const levels = 9000 // under the decoder's own limit of 10000
	body := `{"jsonrpc":"2.0","id":1,"result":` +
		strings.Repeat(`{"taskId":"t","status":"completed","result":`, levels) +
		`{"n":"` + strings.Repeat("a ", 500*1024/2) + `"}` + strings.Repeat("}", levels) + `}`
	start := time.Now()
	res := driveStdio(t, body)
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Errorf("%d nested tasks took %s", levels, elapsed)
	}
	if res.outcome == outcomeRewritten {
		t.Errorf("outcome %s", res.outcome)
	}
}
