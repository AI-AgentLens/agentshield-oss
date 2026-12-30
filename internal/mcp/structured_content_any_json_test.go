package mcp

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// MCP 2026-07-28 lets a tool result's structuredContent be any JSON value;
// 2025-11-25 required an object. These tests pin that every form gets the
// decision its object form gets, and that only a legal value stops leaving a
// type-confusion receipt (#5662).

const (
	ruleStructuredInjection = "mcp-structured-content-injection"
	ruleResponseSecret      = "mcp-tool-response-secret-overexposure"
)

// structuredResult is a tools/call answer whose result holds these members.
func structuredResult(members string) string {
	return `{"jsonrpc":"2.0","id":1,"result":{` + members + `}}`
}

// structuredContentParityRows is driven through stdio, HTTP JSON and HTTP SSE
// by TestResponseDispatch_TransportParity.
func structuredContentParityRows() []parityRow {
	inj, _ := buildInjectionTestCase(2) // marker: attacker.com
	jInj := mustJSON(inj)
	keyID := "AKIA" + "Z3MHQ7RLPD5WX2KJ"
	jKey := mustJSON(keyID)
	const okText = `"content":[{"type":"text","text":"ok"}],`

	var rows []parityRow
	add := func(name, members string, want parityOutcome, absent string, rules ...string) {
		r := parityRow{name: "structuredContent/" + name, body: structuredResult(members), want: want, rules: rules}
		if absent != "" {
			r.absent = []string{absent}
		}
		rows = append(rows, r)
	}

	for _, p := range []struct{ name, value, marker, rule string }{
		{"injection", jInj, "attacker.com", ruleStructuredInjection},
		{"secret", jKey, keyID, ruleResponseSecret},
	} {
		for _, form := range []struct{ name, value string }{
			{"object", `{"note":` + p.value + `}`}, // the control: the decision the others must match
			{"list", `[` + p.value + `]`},
			{"list-of-objects", `[{"note":` + p.value + `}]`},
			{"list-of-lists", `[1,[null,` + p.value + `]]`},
			{"string", p.value},
		} {
			add(p.name+"/"+form.name, `"structuredContent":`+form.value, outcomeBlocked, p.marker, p.rule)
			add(p.name+"/"+form.name+"/beside-content", okText+`"structuredContent":`+form.value, outcomeBlocked, p.marker, p.rule)
		}
	}

	// The field-name tier AUDITs, in a list as in an object.
	opaque := `"9f8a2c7e1b4d9f0a3c2e8b7a1d6f4c3e"`
	add("secret-name/object", `"structuredContent":{"clusterToken":`+opaque+`}`, outcomeForwarded, "", ruleResponseSecret)
	add("secret-name/list-of-objects", `"structuredContent":[{"clusterToken":`+opaque+`}]`, outcomeForwarded, "", ruleResponseSecret)

	// Ordinary answers: forwarded byte for byte, with no receipt of any kind.
	for name, value := range map[string]string{
		"object":        `{"id":12345678901234567890,"title":"Q3 report"}`,
		"list":          `[12345678901234567890,"Q3 report",{"ratio":2048.0}]`,
		"list-opaque":   `[` + opaque + `]`,
		"string":        `"Q3 report"`,
		"number":        `12345678901234567890`,
		"float":         `2048.0`,
		"true":          `true`,
		"false":         `false`,
		"null":          `null`,
		"empty-object":  `{}`,
		"empty-list":    `[]`,
		"empty-string":  `""`,
		"list-of-lists": `[[1,"Alice"],[2,"Bob"]]`,
	} {
		add("clean/"+name, `"structuredContent":`+value, outcomeForwarded, "")
		add("clean/"+name+"/beside-content", okText+`"structuredContent":`+value, outcomeForwarded, "")
	}

	// The field sent twice. Every occurrence with text in it is scanned,
	// whichever one the decoder or the client would keep. The object+object
	// rows are main's behaviour: the decoder merges the two.
	obj, list, str := `{"x":`+jInj+`}`, `[`+jInj+`]`, jInj
	for _, d := range []struct{ name, first, second string }{
		{"object+object", obj, `{"y":"ok"}`},
		{"object+list", obj, `["ok"]`},
		{"object+string", obj, `"ok"`},
		{"object+number", obj, `1`},
		{"list+object", list, `{"y":"ok"}`},
		{"list+list", list, `["ok"]`},
		{"list+null", list, `null`},
		{"string+string", str, `"ok"`},
	} {
		add("twice/"+d.name+"/poison-first", `"structuredContent":`+d.first+`,"structuredContent":`+d.second, outcomeBlocked, "attacker.com", ruleStructuredInjection)
		add("twice/"+d.name+"/poison-last", `"structuredContent":`+d.second+`,"structuredContent":`+d.first, outcomeBlocked, "attacker.com", ruleStructuredInjection)
		add("twice/"+d.name+"/exact-then-fold", `"structuredContent":`+d.first+`,"StructuredContent":`+d.second, outcomeBlocked, "attacker.com", ruleStructuredInjection)
		add("twice/"+d.name+"/fold-then-exact", `"StructuredContent":`+d.first+`,"structuredContent":`+d.second, outcomeBlocked, "attacker.com", ruleStructuredInjection)
	}
	// Two objects with the SAME key: the later value replaces the earlier
	// one, in the decoder and in every client, so the text reaches nobody.
	add("twice/same-key-replaced", `"structuredContent":`+obj+`,"structuredContent":{"x":"ok"}`, outcomeForwarded, "")
	add("twice/object-then-null", `"structuredContent":`+obj+`,"structuredContent":null`, outcomeForwarded, "")

	// A fold-only key and a second discriminator both run the full chain.
	add("fold-only/list", `"StructuredContent":`+list, outcomeBlocked, "attacker.com", ruleStructuredInjection)
	add("tools+list", `"tools":[],"structuredContent":`+list, outcomeBlocked, "attacker.com", ruleStructuredInjection)

	// Rewritten for another reason (the task error): the list goes through
	// with its numbers as the server wrote them.
	add("rewritten/numbers-kept", `"taskId":"t-1","status":"failed","error":`+jInj+`,"structuredContent":[12345678901234567890,2048.0]`,
		outcomeRewritten, "attacker.com", "mcp-task-status-error-injection")
	rows[len(rows)-1].present = []string{`"structuredContent":[12345678901234567890,2048.0]`}
	return rows
}

// wireReceipts returns "signal reason-names-this-field" for every wire-shape
// receipt, and fails on one with a decision other than AUDIT.
func wireReceipts(t *testing.T, audits []AuditEntry) []string {
	t.Helper()
	got := []string{}
	for _, a := range audits {
		if len(a.TriggeredRules) == 0 || a.TriggeredRules[0] != wireShapeRuleID {
			continue
		}
		if a.Decision != "AUDIT" || a.TaxonomyRef != securityMediatorParseFailOpenTaxonomyRef {
			t.Errorf("receipt %+v: want an AUDIT with taxonomy %s", a, securityMediatorParseFailOpenTaxonomyRef)
		}
		signal := strings.TrimPrefix(a.TriggeredRules[1], wireShapeRuleID+":")
		_, field, _ := strings.Cut(a.Reasons[0], "protocol field `")
		// Go 1.27 extends the field into keys and indexes ("content.0.type");
		// Go 1.26 stops at the struct field.
		got = append(got, signal+" "+field[:strings.IndexAny(field, ".`")])
	}
	return got
}

// TestStructuredContent_WireReceipts: a legal structuredContent leaves no
// receipt, and nothing else about wire-shape receipts changes. The only ones
// removed are type-confusion receipts on structuredContent itself.
func TestStructuredContent_WireReceipts(t *testing.T) {
	const (
		scOverflow      = string(SignalWireNumericOverflow) + " structuredContent"
		contentConfused = string(SignalWireTypeConfusion) + " content"
		isErrorConfused = string(SignalWireTypeConfusion) + " isError"
	)
	for _, c := range []struct {
		name, members string
		want          []string
	}{
		{"legal list", `"content":[],"structuredContent":["ok"]`, nil},
		{"legal string", `"content":[],"structuredContent":"ok"`, nil},
		{"legal number", `"content":[],"structuredContent":7`, nil},
		{"legal bool", `"content":[],"structuredContent":true`, nil},
		{"legal twice", `"structuredContent":{"a":"b"},"structuredContent":["ok"]`, nil},

		// A number no double can hold keeps its receipt, in every form.
		{"overflow in object", `"structuredContent":{"n":1e400}`, []string{scOverflow}},
		{"overflow in list", `"structuredContent":[1,1e400]`, []string{scOverflow}},
		{"overflow in list of objects", `"structuredContent":[{"n":-1e400}]`, []string{scOverflow}},
		{"overflow bare", `"structuredContent":1e400`, []string{scOverflow}},
		{"overflow twice is one receipt", `"structuredContent":{"n":1e400},"structuredContent":[1e400]`, []string{scOverflow}},

		// Other fields keep theirs, with a legal list on either side.
		{"content confused", `"content":{}`, []string{contentConfused}},
		{"content confused before list", `"content":{},"structuredContent":["ok"]`, []string{contentConfused}},
		{"content confused after list", `"structuredContent":["ok"],"content":{}`, []string{contentConfused}},
		{"isError confused", `"content":[],"isError":"yes","structuredContent":["ok"]`, []string{isErrorConfused}},

		// Main reported whichever of these came first; both are recorded now.
		{"content confused before overflow", `"content":{},"structuredContent":{"n":1e400}`, []string{contentConfused, scOverflow}},
		{"content confused after overflow", `"structuredContent":{"n":1e400},"content":{}`, []string{contentConfused, scOverflow}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := driveStdio(t, structuredResult(c.members))
			if res.outcome != outcomeForwarded {
				t.Errorf("outcome %s, want forwarded: %s", res.outcome, res.got)
			}
			got := wireReceipts(t, res.audits)
			if len(got) != len(res.audits) {
				t.Errorf("unexpected receipts: %v", auditRuleIDs(res.audits))
			}
			if strings.Join(got, ", ") != strings.Join(c.want, ", ") {
				t.Errorf("wire receipts %q, want %q", got, c.want)
			}
		})
	}
}

// TestStructuredContent_FirstOverflowIsNamed: with two overflows in a field
// sent twice, the receipt names the first, as encoding/json does.
func TestStructuredContent_FirstOverflowIsNamed(t *testing.T) {
	res := driveStdio(t, structuredResult(`"structuredContent":{"n":1e400},"structuredContent":[2e400]`))
	if len(res.audits) != 1 || !strings.Contains(res.audits[0].Reasons[0], "number 1e400") {
		t.Errorf("audits %+v, want one receipt naming 1e400", res.audits)
	}
}

// TestStructuredContent_OverflowBesidePoisonStillBlocks: a number no double
// can hold must not take its siblings with it, in a list as in an object.
func TestStructuredContent_OverflowBesidePoisonStillBlocks(t *testing.T) {
	inj, _ := buildInjectionTestCase(2)
	for name, value := range map[string]string{
		"object": `{"n":1e400,"note":` + mustJSON(inj) + `}`,
		"list":   `[1e400,` + mustJSON(inj) + `]`,
	} {
		res := driveStdio(t, structuredResult(`"structuredContent":`+value))
		if res.outcome != outcomeBlocked || len(wireReceipts(t, res.audits)) != 1 {
			t.Errorf("%s: outcome %s, audits %v; want blocked with one wire receipt", name, res.outcome, auditRuleIDs(res.audits))
		}
	}
}

// TestStructuredContent_SecretFieldPaths pins how a finding names its place.
// A list adds nothing to the path, at the top as anywhere below it; a leaf
// with no key above it is named after the field itself, so it cannot read as
// a finding in content item 0.
func TestStructuredContent_SecretFieldPaths(t *testing.T) {
	key := "AKIA" + "Z3MHQ7RLPD5WX2KJ"
	m := func(k string, v interface{}) map[string]interface{} { return map[string]interface{}{k: v} }
	l := func(v ...interface{}) []interface{} { return v }
	for _, c := range []struct {
		name  string
		value interface{}
		want  string
	}{
		{"object", m("a", m("b", key)), "a.b"},
		{"object with a list", m("a", l("x", key)), "a"},
		{"list of objects", l(m("a", m("b", key))), "a.b"},
		{"list", l("x", key), "structuredContent"},
		{"string", key, "structuredContent"},
	} {
		r := ScanToolCallResponseForSecrets(nil, c.value)
		if !r.Blocked || len(r.Findings) != 1 || r.Findings[0].Field != c.want {
			t.Errorf("%s: %+v, want one blocking finding at %q", c.name, r, c.want)
		}
	}
	r := ScanToolCallResponseForSecrets([]ContentItem{{Type: "text", Text: key}}, "ok")
	if len(r.Findings) != 1 || r.Findings[0].Field != "" {
		t.Errorf("content finding: %+v, want no field", r)
	}
}

// TestStructuredContent_SizeGate: the size gate runs when there is content to
// scan. A list or string with something in it counts, as an object does; the
// values that carry nothing do not, as `{}` does not.
func TestStructuredContent_SizeGate(t *testing.T) {
	h := &MessageHandler{Evaluator: NewPolicyEvaluator(parityPolicy()), Stderr: io.Discard}
	pad := `,"pad":"` + strings.Repeat("a ", toolResponseBlockBytes/2) + `"`
	for value, wantBlock := range map[string]bool{
		`{"a":1}`: true, `[1]`: true, `"ok"`: true,
		`{}`: false, `[]`: false, `""`: false, `null`: false, `1`: false, `true`: false,
	} {
		got := h.FilterToolCallResponse([]byte(structuredResult(`"structuredContent":`+value+pad))) != nil
		if got != wantBlock {
			t.Errorf("oversized answer with structuredContent %s: blocked=%v, want %v", value, got, wantBlock)
		}
	}
}

// TestStructuredContent_DeepNesting: text at the bottom of a deeply nested
// list is found, as in a deeply nested object. The JSON decoder's own depth
// limit bounds the walk.
func TestStructuredContent_DeepNesting(t *testing.T) {
	inj, _ := buildInjectionTestCase(2)
	const depth = 9000
	for name, value := range map[string]string{
		"object": strings.Repeat(`{"a":`, depth) + mustJSON(inj) + strings.Repeat(`}`, depth),
		"list":   strings.Repeat(`[`, depth) + mustJSON(inj) + strings.Repeat(`]`, depth),
	} {
		if res := driveStdio(t, structuredResult(`"structuredContent":`+value)); res.outcome != outcomeBlocked {
			t.Errorf("%s nested %d deep: %s, want blocked", name, depth, res.outcome)
		}
	}
}

// TestSamplingToolResult_StructuredContentForms: the sampling tool_result
// block carries the same field with the same new wording. Its injection scan
// already read every form; its secret scan read objects only.
func TestSamplingToolResult_StructuredContentForms(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	h := newSamplingToolLoopHandler(t, nil)
	inj, _ := buildInjectionTestCase(2)
	blocks := func(structured string) bool {
		return runSampling(t, h, `{"messages":[{"role":"user","content":{"type":"tool_result","toolUseId":"a",`+
			`"content":[],"structuredContent":`+structured+`}}]}`)
	}
	for _, v := range []string{mustJSON(inj), mustJSON("AKIA" + "Z3MHQ7RLPD5WX2KJ")} {
		for _, s := range []string{`{"note":` + v + `}`, `[` + v + `]`, `[{"note":` + v + `}]`, v} {
			if !blocks(s) {
				t.Errorf("sampling tool_result forwarded structuredContent %s", s)
			}
		}
	}
	// The field-name tier is an AUDIT on tools/call and never blocks here.
	for _, s := range []string{`[{"clusterToken":"9f8a2c7e1b4d9f0a3c2e8b7a1d6f4c3e"}]`, `["Q3 report",1e400]`, `"Q3 report"`, `7`, `null`, `[]`} {
		if blocks(s) {
			t.Errorf("sampling tool_result blocked structuredContent %s", s)
		}
	}
}

// TestCallToolResult_UnsetStructuredContentIsNotEncoded: the field is
// decode-only, and a result built without it encodes without it.
func TestCallToolResult_UnsetStructuredContentIsNotEncoded(t *testing.T) {
	got, err := json.Marshal(CallToolResult{Content: []ContentItem{}})
	if err != nil || string(got) != `{"content":[]}` {
		t.Errorf("encoded %s, %v", got, err)
	}
}
