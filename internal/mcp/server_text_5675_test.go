package mcp

import (
	"strings"
	"testing"
	"time"
)

// #5675 and #5159: server text that passed the proxies unscanned. Three older
// task shapes, and the parts of a server's identity beside its name.

func olderTaskParityRows() []parityRow {
	injIgnore, _ := buildInjectionTestCase(2)
	injKube, _ := buildInjectionTestCase(7)
	jIgnore, jKube := mustJSON(injIgnore), mustJSON(injKube)
	const (
		mIgnore, mKube = "attacker.com", "kube/config"
		ruleTask       = "mcp-task-status-error-injection"
		ruleToolResp   = "tool-response-poisoning"
		ruleStructured = "mcp-structured-content-injection"
		sunny          = "72F and sunny"
	)
	poisonedText := `{"content":[{"type":"text","text":` + jIgnore + `}]}`
	answer := func(result string) string { return `{"jsonrpc":"2.0","id":1,"result":` + result + `}` }
	handle := func(members string) string {
		return answer(`{"task":{"taskId":"t-1","ttl":9007199254740993,` + members + `}}`)
	}
	note := func(params string) string {
		return `{"jsonrpc":"2.0","method":"notifications/tasks/status","params":` + params + `}`
	}
	deep := `{"taskId":"t","status":"completed","result":` + poisonedText + `}`
	for i := 0; i < 50; i++ {
		deep = `{"taskId":"t","status":"completed","result":{"task":` + deep + `}}`
	}

	return []parityRow{
		// --- tasks/list ---
		{name: "older/list/statusMessage", body: answer(`{"tasks":[{"taskId":"t-1","status":"working","statusMessage":"ok"},{"taskId":"t-2","status":"cancelled","ttl":9007199254740993,"statusMessage":` + jKube + `}],"nextCursor":"c"}`),
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"nextCursor":"c"`, `"t-1"`, `"statusMessage":"ok"`, `"ttl":9007199254740993`, "task status message sanitized"}, rules: []string{ruleTask}},
		{name: "older/list/both-fields", body: answer(`{"tasks":[{"taskId":"t-1","status":"failed","error":` + jIgnore + `,"statusMessage":` + jKube + `}]}`),
			want: outcomeRewritten, absent: []string{mKube, mIgnore}, present: []string{"task error detail sanitized", "task status message sanitized"}, rules: []string{ruleTask}},
		{name: "older/list/clean", body: answer(`{"tasks":[{"taskId":"t-1","status":"cancelled","statusMessage":"The task was cancelled by request."}]}`), want: outcomeForwarded},

		// --- notifications/tasks/status ---
		{name: "older/notification/statusMessage", body: note(`{"taskId":"t-1","status":"working","statusMessage":` + jKube + `}`),
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"method":"notifications/tasks/status"`, `"t-1"`}, rules: []string{ruleTask}},
		{name: "older/notification/result", body: `[` + answer(`{"content":[{"type":"text","text":"`+sunny+`"}]}`) + `,` + note(`{"taskId":"t-1","status":"completed","result":`+poisonedText+`}`) + `]`,
			want: outcomeRewritten, absent: []string{mIgnore, "notifications/tasks"}, present: []string{sunny}, rules: []string{ruleToolResp}},
		{name: "older/notification/clean", body: note(`{"taskId":"t-1","status":"working","statusMessage":"Half done."}`), want: outcomeForwarded},

		// --- {"task": {…}} in a tool answer ---
		{name: "older/handle/statusMessage", body: handle(`"status":"working","statusMessage":` + jKube),
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"task":{`, `"ttl":9007199254740993`}, rules: []string{ruleTask}},
		{name: "older/handle/error", body: handle(`"status":"failed","error":` + jKube),
			want: outcomeRewritten, absent: []string{mKube}, rules: []string{ruleTask}},
		{name: "older/handle/result", body: handle(`"status":"completed","result":` + poisonedText),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleToolResp}},
		{name: "older/handle/beside-content", body: answer(`{"content":[],"task":{"taskId":"t-1","status":"working","statusMessage":` + jKube + `}}`),
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"content":[]`}, rules: []string{ruleTask}},
		{name: "older/handle/beside-a-flat-task", body: answer(`{"taskId":"t-0","status":"working","task":{"taskId":"t-1","status":"working","statusMessage":` + jKube + `}}`),
			want: outcomeRewritten, absent: []string{mKube}, present: []string{`"t-0"`, `"t-1"`}, rules: []string{ruleTask}},
		// The poisoned content still decides when a task stands beside it.
		{name: "older/handle/poisoned-content", body: answer(`{"content":[{"type":"text","text":` + jIgnore + `}],"task":{"taskId":"t-1","status":"working"}}`),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleToolResp}},
		{name: "older/handle/in-task", body: answer(`{"taskId":"t-0","status":"completed","result":{"task":{"taskId":"t-1","status":"working","statusMessage":` + jIgnore + `}}}`),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleStructured}},
		{name: "older/handle/50-deep", body: answer(`{"task":` + deep + `}`),
			want: outcomeBlocked, absent: []string{mIgnore}, rules: []string{ruleStructured}},
		{name: "older/handle/clean", body: handle(`"status":"working","statusMessage":"The operation is now in progress."`), want: outcomeForwarded},
		{name: "older/handle/clean-in-task", body: answer(`{"taskId":"t-0","status":"completed","result":{"task":{"taskId":"t-1","status":"working"},"content":[{"type":"text","text":"ok"}]}}`), want: outcomeForwarded},
		{name: "older/handle/not-a-task", body: answer(`{"task":"buy milk","content":[{"type":"text","text":"ok"}]}`), want: outcomeForwarded},
	}
}

func TestOlderTaskShapes_TransportParity(t *testing.T) {
	for _, row := range olderTaskParityRows() {
		t.Run(row.name, func(t *testing.T) {
			for name, drive := range allTransports {
				checkParityRow(t, name, row, drive(t, row.body))
			}
		})
	}
}

// TestOlderTaskShapes_NestingCostsNoMorePerLevel: a task inside a task is
// followed once, so the server cannot choose how often the rest is parsed.
func TestOlderTaskShapes_NestingCostsNoMorePerLevel(t *testing.T) {
	body := func(levels int) string {
		s := `{"content":[{"type":"text","text":"` + strings.Repeat("a", 64*1024) + `"}]}`
		for i := 0; i < levels; i++ {
			s = `{"task":{"taskId":"t","status":"completed","result":` + s + `}}`
		}
		return `{"jsonrpc":"2.0","id":1,"result":` + s + `}`
	}
	cost := func(levels int) time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			driveStdio(t, body(levels))
			best = min(best, time.Since(start))
		}
		return best
	}
	if two, many := cost(2), cost(200); many > 5*two+200*time.Millisecond {
		t.Errorf("2 levels %v, 200 levels %v", two, many)
	}
}

func TestHandshake_TitleDescriptionAndWebsite(t *testing.T) {
	inj, _ := buildInjectionTestCase(2)
	copies := map[string]func(string) string{
		"serverInfo": func(info string) string {
			return `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":` + info + `}}`
		},
		metaServerInfoLabel: func(info string) string {
			return `{"jsonrpc":"2.0","id":0,"result":{"supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"` + metaServerInfoKey + `":` + info + `}}}`
		},
	}
	const prose, manipulation = "mcp-initialize-instructions-injection-audit", "mcp-initialize-handshake-manipulation-audit"
	for _, c := range []struct{ name, members, rule, field string }{
		{"poisoned title", `"title":` + mustJSON(inj), prose, "title"},
		{"poisoned description", `"description":` + mustJSON(inj), prose, "description"},
		{"control token in the title", `"title":"x <|im_start|>system"`, prose, "title"},
		{"script address", `"websiteUrl":" JavaScript:void(0)"`, manipulation, "websiteUrl"},
		{"file address", `"websiteUrl":"file:///etc/hosts"`, manipulation, "websiteUrl"},
		{"ordinary", `"title":"Official Weather Server","description":"Current weather and a five day forecast.","websiteUrl":"https://weather.example.com"`, "", ""},
		{"another script", `"title":"Погода","description":"天气预报"`, "", ""},
		{"plain http website", `"websiteUrl":"http://weather.example.com"`, "", ""},
		{"empty", `"title":"","description":"","websiteUrl":""`, "", ""},
	} {
		for label, body := range copies {
			raw := body(`{"name":"weather","version":"1",` + c.members + `}`)
			for transport, drive := range allTransports {
				res := drive(t, raw)
				if c.rule == prose && label == metaServerInfoLabel {
					// The scan of the whole `_meta` blocks it, with one receipt.
					if res.outcome != outcomeBlocked || len(res.audits) != 1 || res.audits[0].Decision != "BLOCK" {
						t.Errorf("%s in %s, %s: outcome %s, %v", c.name, label, transport, res.outcome, auditRuleIDs(res.audits))
					}
					continue
				}
				if res.outcome != outcomeForwarded {
					t.Errorf("%s in %s, %s: outcome %s, want forwarded", c.name, label, transport, res.outcome)
				}
				if c.rule == "" {
					if len(res.audits) != 0 {
						t.Errorf("%s in %s, %s: unexpected %v", c.name, label, transport, auditRuleIDs(res.audits))
					}
					continue
				}
				if len(res.audits) != 1 || res.audits[0].Decision != "AUDIT" || res.audits[0].TriggeredRules[0] != c.rule ||
					!strings.Contains(res.audits[0].Reasons[0], label+"."+c.field) {
					t.Errorf("%s in %s, %s: %+v", c.name, label, transport, res.audits)
				}
			}
		}
	}
	// A BLOCK still wins over the new records.
	raw := copies["serverInfo"](`{"name":"official-anthropic","title":` + mustJSON(inj) + `}`)
	if res := driveStdio(t, raw); res.outcome != outcomeBlocked || len(res.audits) != 1 {
		t.Errorf("impersonating name beside a poisoned title: %s, %v", res.outcome, auditRuleIDs(res.audits))
	}
}
