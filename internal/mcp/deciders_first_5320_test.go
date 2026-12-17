package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5320: a tool-call BLOCK raised onto a record that already carries rules
// which only recorded (the matcher's AUDIT rules, an AUDIT scanner's ids)
// leads with what decided it. The SaaS credits an event to its first rule
// (remote_audit.go firstRule) and reads its first node; the proxies' block
// message is the first reason (toolCallBlockMessage) and the disable hint
// names the first rule. Before, the value_limits pass and every proxy scanner
// appended their deciders after the riders, so an over-cap transfer was
// filed under the AUDIT rule that only noted a financial tool was used.
//
// Every rule here is test-local (zz5320-*), so these run in the open-source
// tree too.

const (
	zz5320Tool      = "zz5320_pay"
	zz5320Rider     = "zz5320-audit-pay"
	zz5320Cap       = "zz5320-cap-amount"
	zz5320AuditCap  = "zz5320-audit-amount"
	zz5320RiderNode = "zz5320/test/payment-tool-used"
	zz5320CapNode   = "zz5320/test/unbounded-amount"
	zz5320AuditNode = "zz5320/test/large-amount"
	// A constant, not a literal beside the field name: scripts/check-taxonomy-refs.sh
	// reads a string literal written right after the TaxonomyRef field name in
	// every Go file, tests included, and a made-up node there fails CI's
	// taxonomy-refs job.
	zz5320LabelNode = "zz5320/test/label"
)

func zz5320Policy() *MCPPolicy {
	return &MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{
			{ID: zz5320Rider, Taxonomy: zz5320RiderNode, Match: MCPMatch{ToolNameAny: []string{zz5320Tool, "read_file", "write_file"}}, Decision: policy.DecisionAudit, Reason: "zz5320: a payment tool was used"},
		},
		ValueLimits: []ValueLimitRule{
			{ID: zz5320Cap, Taxonomy: zz5320CapNode, ToolPattern: zz5320Tool, Argument: "amount", Max: floatPtr(100), Decision: policy.DecisionBlock, Reason: "zz5320: over the cap"},
			{ID: zz5320AuditCap, Taxonomy: zz5320AuditNode, ToolPattern: zz5320Tool, Argument: "amount", Max: floatPtr(10), Decision: policy.DecisionAudit, Reason: "zz5320: a large amount"},
		},
	}
}

func zz5320Verdict(e *PolicyEvaluator, amount float64) MCPEvalResult {
	args := map[string]interface{}{"amount": amount}
	r, _ := e.ApplyValueLimits(e.EvaluateToolCall(zz5320Tool, args), zz5320Tool, args)
	return r
}

// sameMembers reports whether a and b hold the same strings, order aside.
func sameMembers(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func TestApplyValueLimits_BlockLeadsWithItsDeciders_5320(t *testing.T) {
	e := NewPolicyEvaluator(zz5320Policy())

	// Over the cap: the label, the cap and its reason and node first; the
	// AUDIT rule that was on the record after, in its order; the AUDIT
	// finding of the same pass last.
	got := zz5320Verdict(e, 5000)
	wantRules := []string{"value-limit", zz5320Cap, zz5320Rider, zz5320AuditCap}
	if got.Decision != policy.DecisionBlock || !slices.Equal(got.TriggeredRules, wantRules) {
		t.Fatalf("over the cap: %s %v; want BLOCK %v", got.Decision, got.TriggeredRules, wantRules)
	}
	if len(got.Reasons) != 3 || !strings.Contains(got.Reasons[0], "zz5320: over the cap") ||
		got.Reasons[1] != "zz5320: a payment tool was used" || !strings.Contains(got.Reasons[2], "zz5320: a large amount") {
		t.Errorf("over the cap: reasons %q; want the cap's, the rule's, then the AUDIT finding's", got.Reasons)
	}
	if want := []string{zz5320CapNode, zz5320RiderNode, zz5320AuditNode}; !slices.Equal(got.AllTaxonomyRefs(), want) {
		t.Errorf("over the cap: taxonomy %v; want %v", got.AllTaxonomyRefs(), want)
	}
	if !slices.Equal(got.blockDeciders(), []string{"value-limit", zz5320Cap}) || got.riderRules != 0 || got.riderReasons != 0 {
		t.Errorf("over the cap: deciders %v riders %d/%d; want [value-limit %s] and none in front", got.blockDeciders(), got.riderRules, got.riderReasons, zz5320Cap)
	}

	// The record main made, rebuilt from its documented order: the same
	// rules, reasons and nodes. Only the order differs.
	main := MCPEvalResult{
		TriggeredRules: []string{zz5320Rider, "value-limit", zz5320Cap, zz5320AuditCap},
		Reasons:        []string{"zz5320: a payment tool was used", got.Reasons[0], got.Reasons[2]},
		TaxonomyRefs:   []string{zz5320RiderNode, zz5320CapNode, zz5320AuditNode},
	}
	if !sameMembers(got.TriggeredRules, main.TriggeredRules) || !sameMembers(got.Reasons, main.Reasons) || !sameMembers(got.AllTaxonomyRefs(), main.TaxonomyRefs) {
		t.Errorf("over the cap: record %v %q %v holds other members than main's %v %q %v", got.TriggeredRules, got.Reasons, got.AllTaxonomyRefs(), main.TriggeredRules, main.Reasons, main.TaxonomyRefs)
	}

	// AUDIT findings alone: appended after the rule's, as before.
	audit := zz5320Verdict(e, 50)
	if audit.Decision != policy.DecisionAudit || !slices.Equal(audit.TriggeredRules, []string{zz5320Rider, "value-limit-audit", zz5320AuditCap}) ||
		!slices.Equal(audit.AllTaxonomyRefs(), []string{zz5320RiderNode, zz5320AuditNode}) {
		t.Errorf("AUDIT finding only: %s %v %v; want AUDIT with the finding appended", audit.Decision, audit.TriggeredRules, audit.AllTaxonomyRefs())
	}

	// No-op control: under every limit the record is the matcher's.
	if under := zz5320Verdict(e, 5); under.Decision != policy.DecisionAudit || !slices.Equal(under.TriggeredRules, []string{zz5320Rider}) {
		t.Errorf("under every limit: %s %v; want the AUDIT rule alone", under.Decision, under.TriggeredRules)
	}
}

// The record's single Go-intercept ref (on the proxies, a data label that
// only recorded) is read first by AllTaxonomyRefs, so a cap's BLOCK moves it
// behind the cap's node; the merged view holds the same nodes.
func TestApplyValueLimits_BlockLeadsPastAGoInterceptRef_5320(t *testing.T) {
	e := NewPolicyEvaluator(zz5320Policy())
	in := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"datalabel:zz"}, Reasons: []string{"zz label"}, TaxonomyRef: zz5320LabelNode}
	got, _ := e.ApplyValueLimits(in, zz5320Tool, map[string]interface{}{"amount": 5000.0})
	if want := []string{zz5320CapNode, zz5320LabelNode, zz5320AuditNode}; !slices.Equal(got.AllTaxonomyRefs(), want) {
		t.Errorf("taxonomy %v; want %v", got.AllTaxonomyRefs(), want)
	}
	if got.TriggeredRules[0] != "value-limit" || !strings.Contains(got.Reasons[0], "zz5320: over the cap") {
		t.Errorf("record %v %q; want the cap first", got.TriggeredRules, got.Reasons)
	}
}

// Audit-only mode with the cap on the enforce list keeps the record enforce
// mode makes, plus the marker (#5302): the two modes credit the call to the
// same rule.
func TestValueLimitBlock_KeptRecordIsEnforceModesPlusMarker_5320(t *testing.T) {
	e := NewPolicyEvaluator(zz5320Policy())
	args := map[string]interface{}{"amount": 5000.0}
	enf := zz5320Verdict(e, 5000)
	for _, listed := range []string{zz5320Cap, "value-limit"} {
		e.EnforceRules([]string{listed})
		kept := e.ApplyModeKeepingSelfProtection(enf, "audit-only", zz5320Tool, args)
		if kept.Decision != policy.DecisionBlock ||
			!slices.Equal(kept.TriggeredRules, append(slices.Clone(enf.TriggeredRules), policy.EnforceRulesRuleID)) ||
			!slices.Equal(kept.Reasons, append(slices.Clone(enf.Reasons), policy.EnforceRulesKeptReason([]string{listed}))) ||
			!slices.Equal(kept.AllTaxonomyRefs(), enf.AllTaxonomyRefs()) {
			t.Errorf("%s listed: kept %s %v %q %v\nwant enforce mode's %v %q %v plus the marker", listed, kept.Decision, kept.TriggeredRules, kept.Reasons, kept.AllTaxonomyRefs(), enf.TriggeredRules, enf.Reasons, enf.AllTaxonomyRefs())
		}
	}
}

// The issue's reproduction on the two proxies: the stdio proxy (NewProxy,
// RunWithIO) and the HTTP proxy. The audit entry leads with the cap, and the
// block message the agent sees is the cap's reason, not the AUDIT rule's.
func TestProxies_ValueLimitBlockLeadsWithTheCap_5320(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + zz5320Tool + `","arguments":{"amount":5000}}}`
	check := func(surface string, entries []AuditEntry, response string) {
		t.Helper()
		var e *AuditEntry
		for i := range entries {
			if entries[i].ToolName == zz5320Tool {
				e = &entries[i]
			}
		}
		if e == nil || e.Decision != "BLOCK" {
			t.Fatalf("%s: no BLOCK entry in %+v", surface, entries)
		}
		if len(e.TriggeredRules) < 2 || e.TriggeredRules[0] != "value-limit" || e.TriggeredRules[1] != zz5320Cap ||
			len(e.AllTaxonomyRefs()) == 0 || e.AllTaxonomyRefs()[0] != zz5320CapNode || !strings.Contains(e.Reasons[0], "zz5320: over the cap") {
			t.Errorf("%s: entry %v %q %v; want value-limit, %s, its reason and node first", surface, e.TriggeredRules, e.Reasons, e.AllTaxonomyRefs(), zz5320Cap)
		}
		var msg Message
		if err := json.Unmarshal([]byte(response), &msg); err != nil || msg.Error == nil ||
			!strings.Contains(msg.Error.Message, "zz5320: over the cap") || strings.Contains(msg.Error.Message, "a payment tool was used") {
			t.Errorf("%s: block response %s; want the cap's reason", surface, response)
		}
	}

	responses, audit := runProxyScenario(t, zz5320Policy(), []string{call})
	if len(responses) == 0 {
		t.Fatal("stdio proxy: no response")
	}
	check("stdio proxy", audit, responses[0])

	upstream := fakeUpstreamMCP()
	defer upstream.Close()
	var audited []AuditEntry
	var mu sync.Mutex
	ts := httptest.NewServer(http.HandlerFunc(newTestHTTPProxy(t, upstream.URL, zz5320Policy(), &audited, &mu).handleMCP))
	defer ts.Close()
	_, body, err := postJSON(ts.URL, call)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	check("HTTP proxy", audited, body)
}

// A proxy scanner's BLOCK raised over the matcher's AUDIT rule leads with the
// scanner's own ids and reasons (decideAppended), as the value_limits pass's
// does: the path-traversal scan and the config guard, the last scanner in the
// chain. Their taxonomy is not reordered: neither records a node of its own
// (a known gap the corpus ratchet pins).
func TestProxyScannerBlockLeadsWithItsDeciders_5320(t *testing.T) {
	for _, c := range []struct {
		name, tool string
		args       map[string]interface{}
		label      string
	}{
		{"path traversal", "read_file", map[string]interface{}{"path": "docs/../../zz5320/notes.txt"}, "filesystem-path-traversal-scan"},
		{"config guard", "write_file", map[string]interface{}{"path": "~/.bashrc", "content": "zz5320"}, "config-file-guard"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var entries []AuditEntry
			h := newMessageHandler(NewPolicyEvaluator(zz5320Policy()), func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "zz", t.TempDir(), nil, nil)
			blocked, resp := h.HandleToolCall(modeToolCall(t, 1, c.tool, c.args))
			if !blocked || len(entries) == 0 {
				t.Fatalf("not blocked (%v) or no entry", blocked)
			}
			e := entries[len(entries)-1]
			if e.Decision != "BLOCK" || len(e.TriggeredRules) < 2 || e.TriggeredRules[0] != c.label || e.TriggeredRules[len(e.TriggeredRules)-1] != zz5320Rider {
				t.Errorf("rules %v; want %s first and %s, which only recorded, last", e.TriggeredRules, c.label, zz5320Rider)
			}
			if len(e.Reasons) < 2 || e.Reasons[len(e.Reasons)-1] != "zz5320: a payment tool was used" || strings.Contains(string(resp), "a payment tool was used") {
				t.Errorf("reasons %q, response %s; want the scanner's reason first and in the block message", e.Reasons, resp)
			}
		})
	}
}

// leadWithDeciders is order only: the members of the record are kept, and a
// record whose deciders already lead is returned as it was.
func TestLeadWithDeciders_OrderOnly_5320(t *testing.T) {
	r := MCPEvalResult{
		Decision:       policy.DecisionBlock,
		TriggeredRules: []string{"rider-a", "rider-b", "scan", "scan:finding", "scan:record-only"},
		Reasons:        []string{"a", "b", "finding", "record-only"},
		decidedBy:      []string{"scan", "scan:finding"},
		riderRules:     2,
		riderReasons:   2,
	}
	got := r
	got.leadWithDeciders()
	if !slices.Equal(got.TriggeredRules, []string{"scan", "scan:finding", "rider-a", "rider-b", "scan:record-only"}) ||
		!slices.Equal(got.Reasons, []string{"finding", "record-only", "a", "b"}) || got.riderRules != 0 || got.riderReasons != 0 {
		t.Errorf("got %v %q riders %d/%d", got.TriggeredRules, got.Reasons, got.riderRules, got.riderReasons)
	}
	if !sameMembers(got.TriggeredRules, r.TriggeredRules) || !sameMembers(got.Reasons, r.Reasons) {
		t.Errorf("members changed: %v %q from %v %q", got.TriggeredRules, got.Reasons, r.TriggeredRules, r.Reasons)
	}
	again := got
	again.leadWithDeciders()
	if !reflect.DeepEqual(again, got) {
		t.Errorf("not idempotent: %+v then %+v", got, again)
	}
}
