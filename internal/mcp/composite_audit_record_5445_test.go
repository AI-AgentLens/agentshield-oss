package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// A session composite that decides AUDIT on a tools/call is named on the one
// record that call writes (#5445). Before the fix it printed a stderr line and
// the call went on to its own evaluation, whose record never named it: its
// rule, reason and taxonomy could not become a receipt. #5347 did the same
// for a composite that BLOCKs.
//
// The finding joins only a record that decides AUDIT or ALLOW in enforce
// mode's terms (no BLOCK, no audit-only downgrade of one): a composite node on
// a BLOCK record would be read as evidence for a BLOCK the composite did not
// decide (#5507 review, C1). What must not change: the decision (the finding
// is added after the decision is final), the block message, every BLOCK
// record, and the record of a call no composite decided.
//
// Every per-kind row runs twice: with the composite's rule in the policy, and
// with the same policy minus the composite rules (the control). The control's
// record is the record the call writes on main, so "decision equals main's"
// is checked on every row, and the composite's rules, reasons and taxonomy
// must be the only addition: the control's are a prefix of the row's.

// compositeAuditPolicy is the composites' sentinel policy at AUDIT
// (compositeBlockPolicy) plus extra, or, with composites false, extra alone.
func compositeAuditPolicy(composites bool, extra ...MCPRule) *MCPPolicy {
	p := &MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}}
	if composites {
		p = compositeBlockPolicy(policy.DecisionAudit)
	}
	p.Rules = append(p.Rules, extra...)
	return p
}

// ownBlock5445 is a rule the call's own evaluation BLOCKs on, for a final
// call that carries the marker argument. It never matches a composite's
// synthetic tool, so no composite decides BLOCK because of it.
var ownBlock5445 = MCPRule{
	ID:       "zz5445-own-block",
	Match:    MCPMatch{ToolNameNotPrefixAny: []string{"__mcp_"}, ArgumentPatterns: map[string]string{"zz5445": "block-me"}},
	Decision: policy.DecisionBlock,
	Reason:   "zz5445 own rule decided",
	Taxonomy: "test-own/zz5445-block",
}

// surfaceRun is one sequence of tools/call requests sent through a proxy.
type surfaceRun struct {
	entries      []AuditEntry // every audit entry, in order
	finalBlocked bool         // the last call did not reach the server
	finalReply   []byte       // what the client got back for the last call when blocked
}

// final returns the last call's record: the last entry, which must be a
// tools/call record of that tool, and one record per call.
func (r surfaceRun) final(t *testing.T, calls []call) AuditEntry {
	t.Helper()
	if len(r.entries) != len(calls) {
		t.Fatalf("%d audit entries for %d calls; want one each: %+v", len(r.entries), len(calls), r.entries)
	}
	e := r.entries[len(r.entries)-1]
	if e.ToolName != calls[len(calls)-1].tool || e.Source != "mcp-proxy" {
		t.Fatalf("last entry is %q from %q; want the final call %q", e.ToolName, e.Source, calls[len(calls)-1].tool)
	}
	return e
}

// toolCallSurface is one proxy a client's tools/call goes through.
type toolCallSurface struct {
	name string
	run  func(t *testing.T, ev *PolicyEvaluator, mode string, calls []call) surfaceRun
}

func toolCallLine(t *testing.T, id int, c call) []byte {
	t.Helper()
	params, err := json.Marshal(map[string]interface{}{"name": c.tool, "arguments": c.args})
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": json.RawMessage(params)})
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// jsonRPCID is the id of one JSON-RPC message, or -1.
func jsonRPCID(line []byte) int {
	var m struct {
		ID *int `json:"id"`
	}
	if json.Unmarshal(line, &m) != nil || m.ID == nil {
		return -1
	}
	return *m.ID
}

// toolCallSurfaces are the two proxies: stdio (Proxy.RunWithIO) and HTTP
// Streamable (HTTPProxy.handleMCP). Each builds its MessageHandler with every
// session tracker (newMessageHandler), as `agentshield mcp-proxy` and
// `mcp-http-proxy` do. Schema-drift state goes to a temporary directory.
func toolCallSurfaces() []toolCallSurface {
	return []toolCallSurface{
		{"stdio", func(t *testing.T, ev *PolicyEvaluator, mode string, calls []call) surfaceRun {
			t.Helper()
			var (
				mu  sync.Mutex
				run surfaceRun
				in  bytes.Buffer
			)
			for i, c := range calls {
				in.Write(toolCallLine(t, i+1, c))
				in.WriteByte('\n')
			}
			p := NewProxy(ProxyConfig{
				Evaluator: ev,
				OnAudit: func(e AuditEntry) {
					mu.Lock()
					defer mu.Unlock()
					run.entries = append(run.entries, e)
				},
				Stderr:              io.Discard,
				ServerName:          "test-server",
				SchemaDriftCacheDir: t.TempDir(),
				Mode:                mode,
			})
			client, server := &bytes.Buffer{}, &bytes.Buffer{}
			p.RunWithIO(&in, client, strings.NewReader(""), newNopWriteCloser(server))
			sc := bufio.NewScanner(client)
			sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
			for sc.Scan() {
				if jsonRPCID(sc.Bytes()) == len(calls) {
					run.finalBlocked = true
					run.finalReply = slices.Clone(sc.Bytes())
				}
			}
			reached := false
			ss := bufio.NewScanner(server)
			ss.Buffer(make([]byte, 0, 64*1024), 4<<20)
			for ss.Scan() {
				if jsonRPCID(ss.Bytes()) == len(calls) {
					reached = true
				}
			}
			if reached == run.finalBlocked {
				t.Fatalf("stdio: final call reached the server = %v and was answered by the proxy = %v", reached, run.finalBlocked)
			}
			mu.Lock()
			defer mu.Unlock()
			return run
		}},
		{"http", func(t *testing.T, ev *PolicyEvaluator, mode string, calls []call) surfaceRun {
			t.Helper()
			var (
				mu      sync.Mutex
				run     surfaceRun
				reached = map[int]bool{}
			)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				id := jsonRPCID(body)
				mu.Lock()
				reached[id] = true
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"result":{"content":[]}}`))
			}))
			defer upstream.Close()
			hp := NewHTTPProxy(HTTPProxyConfig{
				UpstreamURL: upstream.URL,
				Evaluator:   ev,
				OnAudit: func(e AuditEntry) {
					mu.Lock()
					defer mu.Unlock()
					run.entries = append(run.entries, e)
				},
				Stderr:              io.Discard,
				ServerName:          "test-server",
				SchemaDriftCacheDir: t.TempDir(),
				Mode:                mode,
			})
			ts := httptest.NewServer(http.HandlerFunc(hp.handleMCP))
			defer ts.Close()
			var lastReply []byte
			for i, c := range calls {
				resp, err := http.Post(ts.URL, "application/json", bytes.NewReader(toolCallLine(t, i+1, c)))
				if err != nil {
					t.Fatal(err)
				}
				lastReply, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			mu.Lock()
			defer mu.Unlock()
			run.finalBlocked = !reached[len(calls)]
			if run.finalBlocked {
				run.finalReply = lastReply
			}
			return run
		}},
	}
}

func marshal5445(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sequence is a case's prior calls then its final call.
func (tc compositeBlockCase) sequence() []call {
	return append(slices.Clone(tc.prior), tc.final)
}

// withFinalArgs is tc with extra arguments on its final call.
func (tc compositeBlockCase) withFinalArgs(extra map[string]interface{}) compositeBlockCase {
	args := maps.Clone(tc.final.args)
	maps.Copy(args, extra)
	tc.final = call{tc.final.tool, args}
	return tc
}

// isPrefix reports whether p is a prefix of s.
func isPrefix(p, s []string) bool {
	return len(p) <= len(s) && slices.Equal(p, s[:len(p)])
}

// checkOnlyAdded is the invariant every row shares: the record with the
// composite decides as the control (main's record), the block reply is the
// same bytes, and the control's rules, reasons and taxonomy are a prefix of
// the row's: the composite's findings are the only change, and they come
// after everything the call recorded.
func checkOnlyAdded(t *testing.T, with, ctl surfaceRun, we, ce AuditEntry) {
	t.Helper()
	if we.Decision != ce.Decision || we.OriginalDecision != ce.OriginalDecision || we.Flagged != ce.Flagged {
		t.Errorf("decision = %s (original %q, flagged %v); the control (main's record) = %s (original %q, flagged %v)",
			we.Decision, we.OriginalDecision, we.Flagged, ce.Decision, ce.OriginalDecision, ce.Flagged)
	}
	if with.finalBlocked != ctl.finalBlocked || !bytes.Equal(with.finalReply, ctl.finalReply) {
		t.Errorf("blocked = %v reply %s; the control: blocked = %v reply %s", with.finalBlocked, with.finalReply, ctl.finalBlocked, ctl.finalReply)
	}
	if !isPrefix(ce.TriggeredRules, we.TriggeredRules) || !isPrefix(ce.Reasons, we.Reasons) || !isPrefix(ce.AllTaxonomyRefs(), we.AllTaxonomyRefs()) {
		t.Errorf("record rules %v reasons %q taxonomy %v; the control's %v %q %v must lead them unchanged",
			we.TriggeredRules, we.Reasons, we.AllTaxonomyRefs(), ce.TriggeredRules, ce.Reasons, ce.AllTaxonomyRefs())
	}
}

// checkNamesComposite: the record names the composite's rule, its reason and
// its taxonomy. Fails on main, where the record never names it.
func checkNamesComposite(t *testing.T, e AuditEntry, synthetic string) {
	t.Helper()
	id := "sentinel" + synthetic
	if !hasRule(e.TriggeredRules, id) {
		t.Errorf("record rules %v do not name the composite %s", e.TriggeredRules, id)
	}
	if !hasRule(e.Reasons, "composite "+synthetic+" decided") {
		t.Errorf("record reasons %q lack the composite's reason", e.Reasons)
	}
	if !hasRule(e.AllTaxonomyRefs(), compositeSentinelTaxonomy(synthetic)) {
		t.Errorf("record taxonomy %v lacks the composite's node %s", e.AllTaxonomyRefs(), compositeSentinelTaxonomy(synthetic))
	}
}

// The fix, on both proxies, for every session composite, in enforce mode
// (explicit and by default) and in audit-only mode: the composite decides
// AUDIT, the call decides as main does, and its record names the composite.
func TestCompositeAudit_RecordNamesIt_EachProxy_5445(t *testing.T) {
	for _, s := range toolCallSurfaces() {
		for _, tc := range compositeBlockCases() {
			for _, mode := range []string{"", "enforce", "audit-only"} {
				t.Run(s.name+"/"+tc.name+"/mode="+mode, func(t *testing.T) {
					calls := tc.sequence()
					with := s.run(t, NewPolicyEvaluator(compositeAuditPolicy(true)), mode, calls)
					ctl := s.run(t, NewPolicyEvaluator(compositeAuditPolicy(false)), mode, calls)
					we, ce := with.final(t, calls), ctl.final(t, calls)
					t.Logf("ROW|%s|%s|%s|control=%s|with=%s|blocked=%v|rules=%v", s.name, tc.name, mode, ce.Decision, we.Decision, with.finalBlocked, we.TriggeredRules)
					checkOnlyAdded(t, with, ctl, we, ce)
					checkNamesComposite(t, we, tc.synthetic)
				})
			}
		}
	}
}

// checkSameRecord: the record is the control's exactly (main's record), but
// for the timestamp, and so is what the client got back.
func checkSameRecord(t *testing.T, with, ctl surfaceRun, we, ce AuditEntry) {
	t.Helper()
	we.Timestamp, ce.Timestamp = "", ""
	if a, b := marshal5445(t, we), marshal5445(t, ce); !bytes.Equal(a, b) {
		t.Errorf("record %s; want the control's (main's) exactly: %s", a, b)
	}
	if with.finalBlocked != ctl.finalBlocked || !bytes.Equal(with.finalReply, ctl.finalReply) {
		t.Errorf("blocked = %v reply %s; the control: blocked = %v reply %s", with.finalBlocked, with.finalReply, ctl.finalBlocked, ctl.finalReply)
	}
}

// A call its own rule BLOCKs, on which a composite decides AUDIT: the record
// is main's exactly, in enforce mode (BLOCK) and in audit-only mode (AUDIT,
// original BLOCK). A composite's node on a BLOCK record would be read as
// evidence for a BLOCK the composite did not decide (#5507 review, C1).
func TestCompositeAudit_BlockRecordIsMains_5445(t *testing.T) {
	for _, s := range toolCallSurfaces() {
		for _, tc := range compositeBlockCases() {
			tc := tc.withFinalArgs(map[string]interface{}{"zz5445": "block-me"})
			for _, mode := range []string{"enforce", "audit-only"} {
				t.Run(s.name+"/"+tc.name+"/mode="+mode, func(t *testing.T) {
					calls := tc.sequence()
					with := s.run(t, NewPolicyEvaluator(compositeAuditPolicy(true, ownBlock5445)), mode, calls)
					ctl := s.run(t, NewPolicyEvaluator(compositeAuditPolicy(false, ownBlock5445)), mode, calls)
					we, ce := with.final(t, calls), ctl.final(t, calls)
					t.Logf("ROW|%s|%s|%s-block|control=%s|with=%s|blocked=%v|rules=%v", s.name, tc.name, mode, ce.Decision, we.Decision, with.finalBlocked, we.TriggeredRules)
					wantDecision, wantOriginal := "BLOCK", ""
					if mode == "audit-only" {
						wantDecision, wantOriginal = "AUDIT", "BLOCK"
					}
					if we.Decision != wantDecision || we.OriginalDecision != wantOriginal {
						t.Errorf("decision %s (original %q); want %s (original %q)", we.Decision, we.OriginalDecision, wantDecision, wantOriginal)
					}
					checkSameRecord(t, with, ctl, we, ce)
				})
			}
		}
	}
}

// A composite that BLOCKs returns before the call is evaluated, with its own
// record (#5347); that record stays main's, without a composite that decided
// AUDIT earlier on the same call. In audit-only mode the held BLOCK decides
// the record's original decision, so no AUDIT composite joins it either,
// whether enforce_rules keeps the held BLOCK or not, and whether the AUDIT
// composite fired before or after the held one.
func TestCompositeAudit_CompositeBlockRecordIsMains_5445(t *testing.T) {
	burst, lateral := "sentinel"+syntheticApprovalBurst, "sentinel"+syntheticLateralWriteAfterIngest
	// prior: five calls arm the burst (update_ is high-impact), then the
	// ingest arms lateral write; the final call fires both.
	var prior []call
	for i := 0; i < approvalBurstThreshold; i++ {
		prior = append(prior, call{"ping", map[string]interface{}{"n": i}})
	}
	prior = append(prior, lateralIngestFirewallEvents)
	calls := append(prior, lateralWriteDNSRecord)

	// decides sets the two composites' decisions; the others stay AUDIT.
	// drop leaves one rule out: the control, the record main writes.
	decides := func(burstD, lateralD policy.Decision, drop string) *MCPPolicy {
		p := compositeBlockPolicy(policy.DecisionAudit)
		var rules []MCPRule
		for _, r := range p.Rules {
			switch r.ID {
			case drop:
				continue
			case burst:
				r.Decision = burstD
			case lateral:
				r.Decision = lateralD
			}
			rules = append(rules, r)
		}
		p.Rules = rules
		return p
	}
	run := func(t *testing.T, p *MCPPolicy, mode string, enforce []string) (AuditEntry, bool) {
		t.Helper()
		var entries []AuditEntry
		ev := NewPolicyEvaluator(p)
		ev.EnforceRules(enforce)
		h := &MessageHandler{Evaluator: ev, Stderr: io.Discard, ServerName: "test-server", Mode: mode,
			OnAudit:         func(e AuditEntry) { entries = append(entries, e) },
			ApprovalFatigue: NewApprovalFatigueTracker(), LateralWrite: NewLateralWriteTracker()}
		var blocked bool
		for i, c := range calls {
			blocked, _ = h.HandleToolCall(modeToolCall(t, i+1, c.tool, c.args))
			if i < len(calls)-1 && blocked {
				t.Fatalf("arming call %d (%s) blocked", i, c.tool)
			}
		}
		if len(entries) != len(calls) {
			t.Fatalf("%d records for %d calls", len(entries), len(calls))
		}
		e := entries[len(entries)-1]
		e.Timestamp = ""
		return e, blocked
	}
	same := func(t *testing.T, a, b AuditEntry) {
		t.Helper()
		if x, y := marshal5445(t, a), marshal5445(t, b); !bytes.Equal(x, y) {
			t.Errorf("record %s; want the control's (main's) exactly: %s", x, y)
		}
	}
	marker := policy.EnforceRulesRuleID
	audit, block := policy.DecisionAudit, policy.DecisionBlock

	for _, row := range []struct {
		name               string
		burstD, lateralD   policy.Decision
		drop               string // the AUDIT composite, left out for the control
		mode               string
		enforce            []string
		wantDecision, orig string
		wantRules          []string
	}{
		{"enforce: an earlier AUDIT is not on the composite's BLOCK", audit, block, burst, "enforce", nil, "BLOCK", "", []string{lateral}},
		{"audit-only: an earlier AUDIT is not on the held BLOCK's record", audit, block, burst, "audit-only", nil, "AUDIT", "BLOCK", []string{lateral}},
		{"audit-only: a later AUDIT is not on the held BLOCK's record", block, audit, lateral, "audit-only", nil, "AUDIT", "BLOCK", []string{burst}},
		{"audit-only, kept by enforce_rules: an earlier AUDIT is not on it", audit, block, burst, "audit-only", []string{lateral}, "BLOCK", "", []string{lateral, marker}},
		{"audit-only, kept by enforce_rules: a later AUDIT is not on it", block, audit, lateral, "audit-only", []string{burst}, "BLOCK", "", []string{burst, marker}},
	} {
		t.Run(row.name, func(t *testing.T) {
			e, blocked := run(t, decides(row.burstD, row.lateralD, ""), row.mode, row.enforce)
			ctl, ctlBlocked := run(t, decides(row.burstD, row.lateralD, row.drop), row.mode, row.enforce)
			t.Logf("ROW|handler|%s|control=%s|with=%s|blocked=%v|rules=%v", row.name, ctl.Decision, e.Decision, blocked, e.TriggeredRules)
			if e.Decision != row.wantDecision || e.OriginalDecision != row.orig || blocked != ctlBlocked {
				t.Errorf("decision %s (original %q) blocked %v; want %s (original %q), blocked as the control (%v)", e.Decision, e.OriginalDecision, blocked, row.wantDecision, row.orig, ctlBlocked)
			}
			if !slices.Equal(e.TriggeredRules, row.wantRules) {
				t.Errorf("rules %v; want %v", e.TriggeredRules, row.wantRules)
			}
			same(t, e, ctl)
		})
	}
}

// Rules the composite's synthetic call matches but that are not the
// composite's stay off the record (#5507 review, C2): an unanchored customer
// regex that matches the synthetic name by accident, and a broad regex that
// matches only synthetic names without naming one. Both decide AUDIT on the
// synthetic call only (the real tool does not match them).
func TestCompositeAudit_OnlyRulesThatNameTheSyntheticTool_5445(t *testing.T) {
	broad := MCPRule{ID: "zz5445-customer-approv", Match: MCPMatch{ToolNameRegex: "(?i)approv"}, Decision: policy.DecisionAudit,
		Reason: "customer rule on approvals", Taxonomy: "test-customer/approv"}
	anySynthetic := MCPRule{ID: "zz5445-customer-dunder", Match: MCPMatch{ToolNameRegex: "^__.*"}, Decision: policy.DecisionAudit,
		Reason: "customer rule on dunder names", Taxonomy: "test-customer/dunder"}
	tc := compositeBlockCases()[1] // approval burst: final call write_config
	for _, s := range toolCallSurfaces() {
		t.Run(s.name, func(t *testing.T) {
			calls := tc.sequence()
			with := s.run(t, NewPolicyEvaluator(compositeAuditPolicy(true, broad, anySynthetic)), "enforce", calls)
			ctl := s.run(t, NewPolicyEvaluator(compositeAuditPolicy(false, broad, anySynthetic)), "enforce", calls)
			we, ce := with.final(t, calls), ctl.final(t, calls)
			t.Logf("ROW|%s|customer regexes|control=%s|with=%s|rules=%v", s.name, ce.Decision, we.Decision, we.TriggeredRules)
			checkOnlyAdded(t, with, ctl, we, ce)
			checkNamesComposite(t, we, tc.synthetic)
			for _, r := range []MCPRule{broad, anySynthetic} {
				if hasRule(we.TriggeredRules, r.ID) || hasRule(we.AllTaxonomyRefs(), r.Taxonomy) {
					t.Errorf("record %v %v names %s, which only matched the synthetic tool by accident", we.TriggeredRules, we.AllTaxonomyRefs(), r.ID)
				}
			}
		})
	}
}

// The real composite rules (premium): each AUDIT composite the packs ship is
// named on the stdio proxy's record with its own taxonomy node when the call
// decides AUDIT, the record is main's exactly when the call BLOCKs, and the
// call decides as it does with that rule switched off.
func TestCompositeAudit_ShippedRules_5445(t *testing.T) {
	// The composite rules are in packs/premium/mcp/mcp-agentic-attacks.yaml.
	ossbuild.SkipPremiumSized(t)
	shipped := map[string]string{
		syntheticApprovalBurst:           "mcp-agentic-audit-approval-burst-rate",
		syntheticSubAgentScopeWidening:   "mcp-agentic-audit-subagent-scope-widening",
		syntheticLethalTrifecta:          "mcp-agentic-audit-lethal-trifecta-session-composite",
		syntheticCompoSkillChain:         "mcp-agentic-audit-composkill-cross-skill-composition-chain",
		syntheticLateralWriteAfterIngest: "mcp-agentic-audit-lateral-write-after-untrusted-ingest",
		syntheticBrowserGameJailbreak:    "mcp-agentic-audit-browser-game-jailbreak-session-composite",
		syntheticFetchDiversityBurst:     "mcp-agentic-audit-fetch-diversity-burst",
	}
	stdio := toolCallSurfaces()[0]
	seen, named := 0, 0
	for _, tc := range compositeBlockCases() {
		id, ok := shipped[tc.synthetic]
		if !ok {
			continue
		}
		seen++
		t.Run(tc.name, func(t *testing.T) {
			calls := tc.sequence()
			ev := mcpEvaluatorFromDirs(t, mcpPacksDir(), premiumMCPPacksDir())
			node := ev.RuleTaxonomyRefs([]string{id})
			if len(node) != 1 {
				t.Fatalf("rule %s: declared taxonomy %v; want one node (is it still shipped?)", id, node)
			}
			off := mcpEvaluatorFromDirs(t, mcpPacksDir(), premiumMCPPacksDir())
			off.DisableRules([]string{id})
			with, ctl := stdio.run(t, ev, "enforce", calls), stdio.run(t, off, "enforce", calls)
			we, ce := with.final(t, calls), ctl.final(t, calls)
			t.Logf("ROW|shipped|%s|control=%s|with=%s|rules=%v|taxonomy=%v", tc.name, ce.Decision, we.Decision, we.TriggeredRules, we.AllTaxonomyRefs())
			if ce.Decision == "BLOCK" {
				checkSameRecord(t, with, ctl, we, ce)
				return
			}
			named++
			checkOnlyAdded(t, with, ctl, we, ce)
			if !hasRule(we.TriggeredRules, id) || !hasRule(we.AllTaxonomyRefs(), node[0]) {
				t.Errorf("record rules %v taxonomy %v; want %s and its node %s", we.TriggeredRules, we.AllTaxonomyRefs(), id, node[0])
			}
		})
	}
	if seen != len(shipped) || named == 0 {
		t.Fatalf("drove %d of %d shipped AUDIT composites, %d onto an AUDIT record", seen, len(shipped), named)
	}
}

// A call the policy ALLOWs (a policy whose default is ALLOW) stays ALLOW when
// a composite decides AUDIT on it: the finding never raises the call's
// decision, it is only named on the record, unflagged, as main records the
// ALLOW.
func TestCompositeAudit_AllowStaysAllow_5445(t *testing.T) {
	allowDefault := func(composites bool) *PolicyEvaluator {
		p := compositeAuditPolicy(composites)
		p.Defaults.Decision = policy.DecisionAllow
		return NewPolicyEvaluator(p)
	}
	for _, s := range toolCallSurfaces() {
		for _, tc := range compositeBlockCases() {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				calls := tc.sequence()
				with := s.run(t, allowDefault(true), "enforce", calls)
				ctl := s.run(t, allowDefault(false), "enforce", calls)
				we, ce := with.final(t, calls), ctl.final(t, calls)
				t.Logf("ROW|%s|%s|allow-default|control=%s|with=%s|blocked=%v|rules=%v", s.name, tc.name, ce.Decision, we.Decision, with.finalBlocked, we.TriggeredRules)
				checkOnlyAdded(t, with, ctl, we, ce)
				checkNamesComposite(t, we, tc.synthetic)
				if we.Decision != "ALLOW" || we.Flagged {
					t.Errorf("decision %s flagged %v; want ALLOW, unflagged, as the control", we.Decision, we.Flagged)
				}
			})
		}
	}
}
