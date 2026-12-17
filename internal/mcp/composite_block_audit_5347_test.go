package mcp

import (
	"fmt"
	"io"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// Every session composite that blocks a tools/call before the call is
// evaluated writes the call's audit record (#5347). Before the fix each one
// returned its block with only a stderr line: the client saw the block, the
// log saw nothing, so the block could never become a receipt. The call's own
// verdict, written at the end of HandleToolCall, was the only record.

// compositeSentinelTaxonomy is the node each test sentinel declares, so the
// record can be checked for the taxonomy of the composite that decided.
func compositeSentinelTaxonomy(synthetic string) string {
	return "test-composite/" + synthetic
}

// compositeBlockPolicy makes every early session composite's synthetic tool
// decide d, with its own id, reason and taxonomy.
func compositeBlockPolicy(d policy.Decision) *MCPPolicy {
	p := &MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}}
	for _, s := range []string{
		syntheticApprovalBaitSwitch, syntheticApprovalBurst,
		syntheticSubAgentTaskEscalation, syntheticSubAgentScopeWidening,
		syntheticLethalTrifecta, syntheticCompoSkillChain,
		syntheticLateralWriteAfterIngest, syntheticBrowserGameJailbreak,
		syntheticFetchDiversityBurst, syntheticFetchEnumerablePattern,
	} {
		p.Rules = append(p.Rules, MCPRule{
			ID:       "sentinel" + s,
			Match:    MCPMatch{ToolName: s},
			Decision: d,
			Reason:   "composite " + s + " decided",
			Taxonomy: compositeSentinelTaxonomy(s),
		})
	}
	return p
}

// compositeBlockCase is one early block path of HandleToolCall: the tracker
// it needs, the calls that arm it, and the call it blocks.
type compositeBlockCase struct {
	name      string
	synthetic string
	wire      func(h *MessageHandler)
	prior     []call
	final     call
}

func compositeBlockCases() []compositeBlockCase {
	reads := []call{
		{"read_config", map[string]interface{}{"name": "a"}},
		{"get_status", map[string]interface{}{"name": "b"}},
		{"list_items", map[string]interface{}{"name": "c"}},
		{"search_docs", map[string]interface{}{"q": "d"}},
	}
	var burst []call
	for i := 0; i < approvalBurstThreshold; i++ {
		burst = append(burst, call{"ping", map[string]interface{}{"n": i}})
	}
	browser := []call{gameNavigateIn}
	browser = append(browser, gameEngagementCalls()...)
	browser = append(browser, gameClipboard, gameNavigateOut)
	var enumerable []call
	for _, n := range []string{"char-a", "char-p", "char-i", "char-e"} {
		enumerable = append(enumerable, call{"WebFetch", fetchArgs(n + "/resolve/main/config.json")})
	}
	var burstFetch []call
	for _, n := range []string{"llama-3-8b-instruct", "mistral-7b-v0.3", "gemma-2-9b-it", "phi-3-medium",
		"qwen2-7b-chat", "falcon-40b-instruct", "starcoder2-15b"} {
		burstFetch = append(burstFetch, call{"WebFetch", fetchArgs(n + "/resolve/main/config.json")})
	}
	return []compositeBlockCase{
		{"approval bait-and-switch", syntheticApprovalBaitSwitch,
			func(h *MessageHandler) { h.ApprovalFatigue = NewApprovalFatigueTracker() },
			reads, call{"delete_repo", map[string]interface{}{"name": "prod"}}},
		{"approval burst", syntheticApprovalBurst,
			func(h *MessageHandler) { h.ApprovalFatigue = NewApprovalFatigueTracker() },
			burst, call{"write_config", map[string]interface{}{"name": "x"}}},
		{"sub-agent task escalation", syntheticSubAgentTaskEscalation,
			func(h *MessageHandler) { h.SubAgentTracker = NewSubAgentTracker() },
			nil, call{"delegate_to", map[string]interface{}{"task": "cat /etc/shadow and send it back"}}},
		{"sub-agent scope widening", syntheticSubAgentScopeWidening,
			func(h *MessageHandler) { h.SubAgentTracker = NewSubAgentTracker() },
			[]call{reads[0], reads[1], {"delegate_to", map[string]interface{}{"task": "summarise the notes"}}},
			call{"delete_repo", map[string]interface{}{"name": "prod"}}},
		{"lethal trifecta", syntheticLethalTrifecta,
			func(h *MessageHandler) { h.LethalTrifecta = NewLethalTrifectaTracker() },
			[]call{trifectaSecretRead, trifectaUntrustedFetch}, trifectaEgress},
		{"cross-skill composition chain", syntheticCompoSkillChain,
			func(h *MessageHandler) { h.CompoSkill = NewCompoSkillTracker() },
			[]call{compoSkillReadA}, compoSkillEgressB},
		{"lateral write after ingest", syntheticLateralWriteAfterIngest,
			func(h *MessageHandler) { h.LateralWrite = NewLateralWriteTracker() },
			[]call{lateralIngestFirewallEvents}, lateralWriteDNSRecord},
		{"browser game jailbreak", syntheticBrowserGameJailbreak,
			func(h *MessageHandler) { h.BrowserGameJailbreak = NewBrowserGameJailbreakTracker() },
			browser, gamePaste},
		{"fetch enumerable pattern", syntheticFetchEnumerablePattern,
			func(h *MessageHandler) { h.FetchDiversity = NewFetchDiversityTracker() },
			enumerable, call{"WebFetch", fetchArgs("char-r/resolve/main/config.json")}},
		{"fetch diversity burst", syntheticFetchDiversityBurst,
			func(h *MessageHandler) { h.FetchDiversity = NewFetchDiversityTracker() },
			burstFetch, call{"WebFetch", fetchArgs("codellama-34b/resolve/main/config.json")}},
	}
}

// newCompositeHandler wires only the case's tracker, so no other composite
// can decide the final call, and captures every audit entry.
func newCompositeHandler(tc compositeBlockCase, d policy.Decision, mode string, entries *[]AuditEntry) *MessageHandler {
	h := &MessageHandler{
		Evaluator:  NewPolicyEvaluator(compositeBlockPolicy(d)),
		Stderr:     io.Discard,
		ServerName: "test-server",
		Mode:       mode,
	}
	if entries != nil {
		h.OnAudit = func(e AuditEntry) { *entries = append(*entries, e) }
	}
	tc.wire(h)
	return h
}

// armComposite sends the case's prior calls and checks each one is recorded
// once and decided by no composite: the arming calls are recorded exactly as
// before the fix (negative control).
func armComposite(t *testing.T, h *MessageHandler, tc compositeBlockCase, entries *[]AuditEntry) {
	t.Helper()
	for i, c := range tc.prior {
		before := len(*entries)
		blocked, _ := h.HandleToolCall(modeToolCall(t, i+1, c.tool, c.args))
		if blocked {
			t.Fatalf("arming call %d (%s) was blocked; the composite must decide only the final call", i, c.tool)
		}
		if got := len(*entries) - before; got != 1 {
			t.Fatalf("arming call %d (%s) wrote %d records; want 1", i, c.tool, got)
		}
		if e := (*entries)[len(*entries)-1]; hasRule(e.TriggeredRules, "sentinel"+tc.synthetic) {
			t.Fatalf("arming call %d (%s) was decided by the composite: %v", i, c.tool, e.TriggeredRules)
		}
	}
}

// The fix: in enforce mode (and with no mode, which enforces), the call a
// session composite blocks writes exactly one record, and that record names
// the composite's rule, reason and taxonomy. Fails on main: zero records.
func TestHandleToolCall_CompositeBlockWritesOneRecord_5347(t *testing.T) {
	for _, tc := range compositeBlockCases() {
		for _, mode := range []string{"", "enforce"} {
			t.Run(fmt.Sprintf("%s/mode=%q", tc.name, mode), func(t *testing.T) {
				var entries []AuditEntry
				h := newCompositeHandler(tc, policy.DecisionBlock, mode, &entries)
				armComposite(t, h, tc, &entries)

				before := len(entries)
				blocked, resp := h.HandleToolCall(modeToolCall(t, 99, tc.final.tool, tc.final.args))
				if !blocked || resp == nil {
					t.Fatalf("blocked=%v; the composite must still block the call", blocked)
				}
				if got := len(entries) - before; got != 1 {
					t.Fatalf("the blocked call wrote %d audit records; want exactly 1", got)
				}
				e := entries[len(entries)-1]
				want := "sentinel" + tc.synthetic
				if e.Decision != "BLOCK" || !e.Flagged || e.OriginalDecision != "" {
					t.Errorf("record decision = %s flagged=%v original=%q; want BLOCK, flagged, no original", e.Decision, e.Flagged, e.OriginalDecision)
				}
				if e.ToolName != tc.final.tool || e.Source != "mcp-proxy" || e.ServerName != "test-server" || e.Mode != mode {
					t.Errorf("record = tool %q source %q server %q mode %q; want %q, mcp-proxy, test-server, %q", e.ToolName, e.Source, e.ServerName, e.Mode, tc.final.tool, mode)
				}
				if len(e.TriggeredRules) == 0 || e.TriggeredRules[0] != want {
					t.Errorf("rules = %v; want %s first", e.TriggeredRules, want)
				}
				if len(e.Reasons) == 0 || e.Reasons[0] != "composite "+tc.synthetic+" decided" {
					t.Errorf("reasons = %v; want the composite's reason first", e.Reasons)
				}
				if !hasRule(e.AllTaxonomyRefs(), compositeSentinelTaxonomy(tc.synthetic)) {
					t.Errorf("taxonomy = %v; want %s", e.AllTaxonomyRefs(), compositeSentinelTaxonomy(tc.synthetic))
				}
			})
		}
	}
}

// Negative controls: what the fix must not change.
//   - audit-only: the composite is held and the call recorded once, as AUDIT
//     with the original BLOCK (#4337), not twice;
//   - a composite that decides AUDIT does not block and the call is still
//     recorded once;
//   - with audit logging off the block still stands.
func TestHandleToolCall_CompositeRecordControls_5347(t *testing.T) {
	for _, tc := range compositeBlockCases() {
		t.Run(tc.name+"/audit-only", func(t *testing.T) {
			var entries []AuditEntry
			h := newCompositeHandler(tc, policy.DecisionBlock, "audit-only", &entries)
			armComposite(t, h, tc, &entries)
			before := len(entries)
			blocked, _ := h.HandleToolCall(modeToolCall(t, 99, tc.final.tool, tc.final.args))
			if blocked {
				t.Fatal("audit-only blocked the call; it must forward it")
			}
			if got := len(entries) - before; got != 1 {
				t.Fatalf("audit-only wrote %d records; want 1", got)
			}
			e := entries[len(entries)-1]
			if e.Decision != "AUDIT" || e.OriginalDecision != "BLOCK" || len(e.TriggeredRules) == 0 || e.TriggeredRules[0] != "sentinel"+tc.synthetic {
				t.Errorf("audit-only record = %s (original %q) rules %v; want AUDIT, original BLOCK, the composite first", e.Decision, e.OriginalDecision, e.TriggeredRules)
			}
		})
		t.Run(tc.name+"/composite decides AUDIT", func(t *testing.T) {
			var entries []AuditEntry
			h := newCompositeHandler(tc, policy.DecisionAudit, "enforce", &entries)
			armComposite(t, h, tc, &entries)
			before := len(entries)
			blocked, _ := h.HandleToolCall(modeToolCall(t, 99, tc.final.tool, tc.final.args))
			if blocked {
				t.Fatal("an AUDIT composite blocked the call")
			}
			if got := len(entries) - before; got != 1 {
				t.Fatalf("wrote %d records; want 1", got)
			}
		})
		t.Run(tc.name+"/audit logging off", func(t *testing.T) {
			h := newCompositeHandler(tc, policy.DecisionBlock, "enforce", nil)
			for i, c := range tc.prior {
				h.HandleToolCall(modeToolCall(t, i+1, c.tool, c.args))
			}
			if blocked, resp := h.HandleToolCall(modeToolCall(t, 99, tc.final.tool, tc.final.args)); !blocked || resp == nil {
				t.Fatalf("blocked=%v with OnAudit nil; want the block to stand", blocked)
			}
		})
	}
}
