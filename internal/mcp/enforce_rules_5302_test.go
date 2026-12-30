package mcp

import (
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5302 on the proxies' own path (MessageHandler.HandleToolCall and
// applyToolCallMode): the policy's enforce_rules keep a BLOCK a listed rule
// decided, in audit-only mode. The proxies add Go scanners after the rule
// matcher, and a scanner that BLOCKs after the rules decided AUDIT leaves
// their AUDIT rules on the record in front of its own: those rules did not
// decide the BLOCK, so a listed one among them keeps nothing (markBlock). The
// same for the task-amplification wrap, which records beside a BLOCK
// (sealDeciders), and for a session composite held in audit-only mode.

func er5302Policy() *MCPPolicy {
	return &MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{
			{ID: "zz5302-proxy-block", Match: MCPMatch{ToolName: "zz5302_note", ArgumentPatterns: map[string]string{"target": "held-*"}}, Decision: policy.DecisionBlock, Reason: "zz5302: held"},
			{ID: "zz5302-proxy-audit", Match: MCPMatch{ToolName: "zz5302_note"}, Decision: policy.DecisionAudit, Reason: "zz5302: every note"},
		},
	}
}

// er5302Call runs one tools/call through a proxy handler in audit-only mode
// with list as the evaluator's enforce_rules, and returns whether it was
// blocked and its record.
func er5302Call(t *testing.T, list []string, args map[string]interface{}, task bool) (bool, AuditEntry, string) {
	t.Helper()
	var entries []AuditEntry
	ev := NewPolicyEvaluator(er5302Policy())
	ev.EnforceRules(list)
	h := newMessageHandler(ev, func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "t", t.TempDir(), nil, nil)
	h.Mode = "audit-only"
	p := map[string]interface{}{"name": "zz5302_note", "arguments": args}
	if task {
		p["task"] = true
	}
	params, _ := json.Marshal(p)
	raw, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": json.RawMessage(params)})
	msg, _, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	blocked, resp := h.HandleToolCall(msg)
	if len(entries) == 0 {
		t.Fatal("no audit record")
	}
	return blocked, entries[len(entries)-1], string(resp)
}

func er5302KeyArg() string {
	return "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEow\n-----END " + "RSA PRIVATE KEY-----"
}

func TestApplyToolCallMode_EnforceRules_5302(t *testing.T) {
	held := map[string]interface{}{"target": "held-1"}
	secret := map[string]interface{}{"target": "free", "body": er5302KeyArg()}
	if !ScanToolCallContent("zz5302_note", secret).Blocked {
		t.Fatal("setup: the content scanner does not BLOCK the fixture")
	}
	for _, tc := range []struct {
		name string
		list []string
		args map[string]interface{}
		task bool
		kept string // "": lowered
	}{
		{"rule listed", []string{"zz5302-proxy-block"}, held, false, "zz5302-proxy-block"},
		{"rule unlisted", []string{"zz5302-other"}, held, false, ""},
		{"a listed AUDIT rule beside the rule's BLOCK", []string{"zz5302-proxy-audit"}, held, false, ""},
		// A Go scanner BLOCKs after the rules decided AUDIT: the listed
		// AUDIT rule is on the record, in front of the scanner's ids.
		{"a listed AUDIT rule in front of a scanner's BLOCK", []string{"zz5302-proxy-audit"}, secret, false, ""},
		{"the scanner listed", []string{"argument-content-scan"}, secret, false, "argument-content-scan"},
		// The task-amplification wrap records beside the BLOCK after it.
		{"a listed wrap id beside the rule's BLOCK", []string{"task-amplification-expensive-wrap"}, held, true, ""},
		{"rule listed, task-augmented", []string{"zz5302-proxy-block"}, held, true, "zz5302-proxy-block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blocked, e, resp := er5302Call(t, tc.list, tc.args, tc.task)
			if tc.task && !slices.Contains(e.TriggeredRules, "task-amplification-expensive-wrap") {
				t.Fatalf("setup: the record %v does not carry the task-amplification wrap", e.TriggeredRules)
			}
			if tc.args["body"] != nil && slices.Equal(tc.list, []string{"zz5302-proxy-audit"}) && !slices.Contains(e.TriggeredRules, "zz5302-proxy-audit") {
				t.Fatalf("setup: the record %v does not carry the listed AUDIT rule, so the row tests nothing", e.TriggeredRules)
			}
			if tc.kept == "" {
				if blocked || e.Decision != "AUDIT" || e.OriginalDecision != "BLOCK" || slices.Contains(e.TriggeredRules, policy.EnforceRulesRuleID) {
					t.Errorf("list %v: blocked %v, record %s (original %q) %v; want forwarded, AUDIT with original BLOCK", tc.list, blocked, e.Decision, e.OriginalDecision, e.TriggeredRules)
				}
				return
			}
			// Kept: the listed rule that decided is the record's first rule,
			// even where the scanner BLOCKed after the matcher's AUDIT rule
			// was recorded (that rule moves behind), and the record carries
			// the marker and the line naming the enforce list.
			if !blocked || e.Decision != "BLOCK" || e.OriginalDecision != "" || len(e.TriggeredRules) < 2 ||
				e.TriggeredRules[0] != tc.kept || !slices.Contains(e.TriggeredRules, policy.EnforceRulesRuleID) ||
				!slices.Contains(e.Reasons, policy.EnforceRulesKeptReason([]string{tc.kept})) {
				t.Errorf("list %v: blocked %v, record %s (original %q) %v %q; want BLOCK kept for %s, which leads", tc.list, blocked, e.Decision, e.OriginalDecision, e.TriggeredRules, e.Reasons, tc.kept)
			}
			if strings.Contains(e.Reasons[0], "is on the enforce list") {
				t.Errorf("list %v: first reason %q; want the rule's own", tc.list, e.Reasons[0])
			}
			// The agent sees the rule's own block message, then the line
			// naming the enforce list (toolCallBlockMessage).
			if !strings.Contains(resp, e.Reasons[0]) || !strings.Contains(resp, "is on the enforce list") {
				t.Errorf("list %v: block response %s; want the rule's message %q and the enforce-list line", tc.list, resp, e.Reasons[0])
			}
		})
	}
}

// Enforce mode on the proxy: the list changes nothing.
func TestApplyToolCallMode_EnforceRules_EnforceModeUnchanged_5302(t *testing.T) {
	r := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"zz5302-proxy-block"}, Reasons: []string{"x"}}
	ev := NewPolicyEvaluator(er5302Policy())
	ev.EnforceRules([]string{"zz5302-proxy-block"})
	h := &MessageHandler{Evaluator: ev}
	if got := h.applyToolCallMode(r, nil, false, "zz5302_note", nil); got.Decision != policy.DecisionBlock || !slices.Equal(got.TriggeredRules, r.TriggeredRules) || got.OriginalDecision != "" {
		t.Errorf("enforce mode: %+v; want the verdict unchanged", got)
	}
}

// A tie inside the evaluator (the case-folded reading, #4194) keeps the
// as-written record; a listed rule that BLOCKs only in the folded reading
// still decided the call's BLOCK (tiedBlock), as the shell's keptOnTie
// keeps a BLOCK only another reading's listed rule made. The kept record
// leads with that listed rule and the reason it had in the folded reading,
// then the as-written record (#5349).
func TestStricterMCPResult_FoldedReadingsListedRuleCounts_5302(t *testing.T) {
	pol := &MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{
			{ID: "zz5302-any-read", Match: MCPMatch{ToolName: "zz5302_read"}, Decision: policy.DecisionBlock, Reason: "every read"},
			{ID: "zz5302-lower-path", Match: MCPMatch{ToolName: "zz5302_read", ArgumentPatterns: map[string]string{"path": "/tmp/zz5302/held/*"}}, Decision: policy.DecisionBlock, Reason: "held path"},
		},
	}
	args := map[string]interface{}{"path": "/tmp/ZZ5302/HELD/x"}
	enf := NewPolicyEvaluator(pol).EvaluateToolCall("zz5302_read", args)
	if enf.Decision != policy.DecisionBlock || slices.Contains(enf.TriggeredRules, "zz5302-lower-path") {
		t.Fatalf("setup: %s %v; want BLOCK whose as-written record does not name zz5302-lower-path", enf.Decision, enf.TriggeredRules)
	}
	if folded := NewPolicyEvaluator(pol).EvaluateToolCall("zz5302_read", map[string]interface{}{"path": "/tmp/zz5302/held/x"}); !slices.Contains(folded.TriggeredRules, "zz5302-lower-path") {
		t.Fatalf("setup: the lower-case spelling %v does not fire zz5302-lower-path", folded.TriggeredRules)
	}
	ev := NewPolicyEvaluator(pol)
	ev.EnforceRules([]string{"zz5302-lower-path"})
	got := ev.ApplyModeKeepingSelfProtection(ev.EvaluateToolCall("zz5302_read", args), "audit-only", "zz5302_read", args)
	if n := len(got.TriggeredRules); got.Decision != policy.DecisionBlock || n < 3 || got.TriggeredRules[0] != "zz5302-lower-path" ||
		got.TriggeredRules[n-1] != policy.EnforceRulesRuleID || !slices.Equal(got.TriggeredRules[1:n-1], enf.TriggeredRules) ||
		len(got.Reasons) == 0 || got.Reasons[0] != "held path" {
		t.Errorf("%s (original %q) %v %q; want BLOCK, the listed rule and its reason, the as-written record, then %s", got.Decision, got.OriginalDecision, got.TriggeredRules, got.Reasons, policy.EnforceRulesRuleID)
	}
	ev.EnforceRules([]string{"zz5302-unrelated"})
	if got := ev.ApplyModeKeepingSelfProtection(ev.EvaluateToolCall("zz5302_read", args), "audit-only", "zz5302_read", args); got.Decision != policy.DecisionAudit {
		t.Errorf("control, nothing listed decides: %s; want AUDIT", got.Decision)
	}
}

// Review mutant (a) on a4c644d6: on a proxy, a session composite held in
// audit-only mode and the call's own BLOCK by a listed rule. The listed rule
// still decided the BLOCK, so it is kept; the composite leads the record, as
// it does in enforce mode, and it decided too.
func TestApplyToolCallMode_HeldCompositeAndListedBlock_5302(t *testing.T) {
	ev := NewPolicyEvaluator(er5302Policy())
	ev.EnforceRules([]string{"zz5302-proxy-block"})
	h := &MessageHandler{Evaluator: ev, Mode: "audit-only", Stderr: io.Discard}
	// Evaluator results: their deciders are recorded (decidedBy).
	held := []MCPEvalResult{{Decision: policy.DecisionBlock, TriggeredRules: []string{"zz5302-composite"}, Reasons: []string{"composite"}, decidedBy: []string{"zz5302-composite"}}}
	own := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"zz5302-proxy-block"}, Reasons: []string{"zz5302: held"}, decidedBy: []string{"zz5302-proxy-block"}}
	got := h.applyToolCallMode(own, held, false, "zz5302_note", map[string]interface{}{"target": "held-1"})
	n := len(got.TriggeredRules)
	if got.Decision != policy.DecisionBlock || got.OriginalDecision != "" || n < 3 || got.TriggeredRules[0] != "zz5302-composite" ||
		!slices.Contains(got.TriggeredRules, "zz5302-proxy-block") || got.TriggeredRules[n-1] != policy.EnforceRulesRuleID {
		t.Errorf("held composite + listed BLOCK: %s (original %q) %v; want BLOCK kept, the composite first, the marker last", got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
	// Control: the composite alone is not listed, and the call's own verdict
	// only recorded (AUDIT): lowered.
	own.Decision, own.decidedBy = policy.DecisionAudit, nil
	if got := h.applyToolCallMode(own, held, false, "zz5302_note", map[string]interface{}{"target": "held-1"}); got.Decision != policy.DecisionAudit || got.OriginalDecision != policy.DecisionBlock {
		t.Errorf("held composite + the listed rule at AUDIT: %s (original %q) %v; want AUDIT with original BLOCK", got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
}

// Review mutant (b) on a4c644d6: only a BLOCK is kept. A listed rule that
// decided REQUIRE_APPROVAL is lowered as before, and a listed rule at AUDIT
// gets no marker, on the tool-call surfaces' mode (ApplyModeKeepingSelfProtection)
// and the proxies'.
func TestEnforceRules_OnlyABlockIsKept_ToolCalls_5302(t *testing.T) {
	ev := NewPolicyEvaluator(er5302Policy())
	ev.EnforceRules([]string{"zz5302-proxy-block"})
	h := &MessageHandler{Evaluator: ev, Mode: "audit-only", Stderr: io.Discard}
	args := map[string]interface{}{"target": "held-1"}
	for _, c := range []struct {
		name     string
		decision policy.Decision
		want     policy.Decision
		original policy.Decision
	}{
		{"REQUIRE_APPROVAL", policy.DecisionRequireApproval, policy.DecisionAudit, policy.DecisionRequireApproval},
		{"AUDIT", policy.DecisionAudit, policy.DecisionAudit, ""},
	} {
		// decidedBy as if the rule decided at its decision: only the BLOCK
		// guard keeps these from being kept.
		r := MCPEvalResult{Decision: c.decision, TriggeredRules: []string{"zz5302-proxy-block"}, Reasons: []string{"x"}, decidedBy: []string{"zz5302-proxy-block"}}
		for surface, got := range map[string]MCPEvalResult{
			"ApplyModeKeepingSelfProtection": ev.ApplyModeKeepingSelfProtection(r, "audit-only", "zz5302_note", args),
			"proxy":                          h.applyToolCallMode(r, nil, false, "zz5302_note", args),
		} {
			if got.Decision != c.want || got.OriginalDecision != c.original || slices.Contains(got.TriggeredRules, policy.EnforceRulesRuleID) {
				t.Errorf("%s, listed rule at %s: %s (original %q) %v; want %s (original %q), no marker", surface, c.name, got.Decision, got.OriginalDecision, got.TriggeredRules, c.want, c.original)
			}
		}
	}
}

// Codex finding 5 on 022cd7a4: a kept session composite's record. Enforce
// mode stops at the composite: the call's own rules are never evaluated, and
// the block carries the composite's evidence. Audit-only holds the composite
// and evaluates on, so its record also carried the call's own AUDIT rule and
// that rule's taxonomy. With the composite listed, the kept record is the
// composite's evidence plus the marker.
func TestApplyToolCallMode_KeptCompositeRecordIsTheComposites_5302(t *testing.T) {
	ev := NewPolicyEvaluator(er5302Policy())
	ev.EnforceRules([]string{"zz5302-composite"})
	h := &MessageHandler{Evaluator: ev, Mode: "audit-only", Stderr: io.Discard}
	composite := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"zz5302-composite"}, Reasons: []string{"composite"},
		TaxonomyRefs: []string{"zz5302/test/composite"}, decidedBy: []string{"zz5302-composite"}}
	own := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"zz5302-proxy-audit"}, Reasons: []string{"zz5302: every note"},
		TaxonomyRefs: []string{"zz5302/test/audit"}}
	got := h.applyToolCallMode(own, []MCPEvalResult{composite}, false, "zz5302_note", map[string]interface{}{"target": "free"})
	if got.Decision != policy.DecisionBlock || got.OriginalDecision != "" ||
		!slices.Equal(got.TriggeredRules, []string{"zz5302-composite", policy.EnforceRulesRuleID}) ||
		!slices.Equal(got.AllTaxonomyRefs(), composite.AllTaxonomyRefs()) ||
		len(got.Reasons) == 0 || got.Reasons[0] != "composite" {
		t.Errorf("kept composite: %s %v %q %v; want BLOCK with the composite's record %v %v, then the marker", got.Decision, got.TriggeredRules, got.Reasons, got.AllTaxonomyRefs(), composite.TriggeredRules, composite.AllTaxonomyRefs())
	}
	// Not listed: lowered with the record audit-only mode keeps today.
	ev.EnforceRules(nil)
	if got := h.applyToolCallMode(own, []MCPEvalResult{composite}, false, "zz5302_note", map[string]interface{}{"target": "free"}); got.Decision != policy.DecisionAudit ||
		!slices.Equal(got.TriggeredRules, []string{"zz5302-composite", "zz5302-proxy-audit"}) {
		t.Errorf("unlisted composite: %s %v; want AUDIT with today's record", got.Decision, got.TriggeredRules)
	}
}

// Codex pass 2, finding B: two session composites BLOCK the same call.
// Enforce mode returns at the first, so its block carries the first
// composite's evidence and never the second's. The kept record is the first
// composite's rules, reasons and taxonomy plus the marker. Only a listed
// decider of that first composite keeps it: a list naming only the second
// keeps nothing, because enforce mode never reports the second's BLOCK.
func TestApplyToolCallMode_TwoBlockingComposites_5302(t *testing.T) {
	ev := NewPolicyEvaluator(er5302Policy())
	h := &MessageHandler{Evaluator: ev, Mode: "audit-only", Stderr: io.Discard}
	first := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"zz5302-composite-1"}, Reasons: []string{"first"},
		TaxonomyRefs: []string{"zz5302/test/first"}, decidedBy: []string{"zz5302-composite-1"}}
	second := MCPEvalResult{Decision: policy.DecisionBlock, TriggeredRules: []string{"zz5302-composite-2"}, Reasons: []string{"second"},
		TaxonomyRefs: []string{"zz5302/test/second"}, decidedBy: []string{"zz5302-composite-2"}}
	own := MCPEvalResult{Decision: policy.DecisionAudit, TriggeredRules: []string{"zz5302-proxy-audit"}, Reasons: []string{"zz5302: every note"}}
	args := map[string]interface{}{"target": "free"}
	for _, c := range []struct {
		name string
		list []string
		kept bool
	}{
		{"first listed", []string{"zz5302-composite-1"}, true},
		{"second listed", []string{"zz5302-composite-2"}, false},
		{"both listed", []string{"zz5302-composite-1", "zz5302-composite-2"}, true},
	} {
		ev.EnforceRules(c.list)
		got := h.applyToolCallMode(own, []MCPEvalResult{first, second}, false, "zz5302_note", args)
		if !c.kept {
			if got.Decision != policy.DecisionAudit || got.OriginalDecision != policy.DecisionBlock || slices.Contains(got.TriggeredRules, policy.EnforceRulesRuleID) {
				t.Errorf("%s: %s (original %q) %v; want AUDIT with original BLOCK", c.name, got.Decision, got.OriginalDecision, got.TriggeredRules)
			}
			continue
		}
		if got.Decision != policy.DecisionBlock || got.OriginalDecision != "" ||
			!slices.Equal(got.TriggeredRules, []string{"zz5302-composite-1", policy.EnforceRulesRuleID}) ||
			!slices.Equal(got.Reasons, []string{"first", policy.EnforceRulesKeptReason([]string{"zz5302-composite-1"})}) ||
			!slices.Equal(got.AllTaxonomyRefs(), first.AllTaxonomyRefs()) {
			t.Errorf("%s: %s %v %q %v; want BLOCK with the first composite's record and the marker", c.name, got.Decision, got.TriggeredRules, got.Reasons, got.AllTaxonomyRefs())
		}
	}
}
