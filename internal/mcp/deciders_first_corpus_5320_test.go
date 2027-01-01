package mcp

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp/scenarios"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/policy/remediation"
)

// TestEveryToolCallBlockLeadsWithItsDeciders_5320 is the ratchet for #5320:
// over every tool-call test row the repository has (the MCP scenario corpus,
// the red-team cases, and every MCP pack rule's inline tests, the optional
// premium packs included), each tool-call BLOCK leads with a finding that
// decided it, on the two shapes the surfaces run:
//
//   - the evaluator's (the hook, mcp-eval and shield-server): the rule
//     matcher, the bare-name reading of an mcp__ name, the value_limits pass.
//     The deciders are decidedBy (blockDeciders).
//   - the proxies' tools/call chain (MessageHandler.HandleToolCall, which the
//     stdio and HTTP proxies share): the same plus every Go scanner and the
//     config guard. Its deciders are read back out of production behaviour,
//     not recomputed here: the same call in audit-only mode with every id on
//     the record listed keeps the BLOCK, and the enforce-list line names the
//     listed ids that decided it (EnforcedDeciders). That kept record must
//     also be enforce mode's plus the marker, so the two modes credit a call
//     to the same rule.
//
// The first reason must be one a deciding finding gave (read from the
// scanner's own findings and their decision, decidingReasons5320), and the
// kept record must lead with the same reason as enforce mode's: the SaaS
// uploads the first reason, and the proxies' block message is it.
//
// The first taxonomy node must be a decider's node too, when a decider has
// one on the record. A BLOCK whose deciders record no node at all (a proxy
// scanner that names only its label and finding ids) is not an order
// question: it is pinned per source in knownDeciderNodeGaps5320, a ceiling
// that may only fall.
//
// By default one row in 16, the evaluator shape on the wire name only, split
// across workers that each hold their own evaluator (the proxy check sets its
// enforce list per row): about 12 s on six cores. The mcp__ name reaches the
// same value_limits pass, and TestEveryToolCallBlockRecordsItsDeciders_5302
// walks it for the deciders. AGENTSHIELD_5320_FULL_SWEEP=1 checks every row
// and both names (17,778 rows, about 15 min on one core).
func TestEveryToolCallBlockLeadsWithItsDeciders_5320(t *testing.T) {
	const sampled = 16
	stride, names := sampled, []string{""}
	if os.Getenv("AGENTSHIELD_5320_FULL_SWEEP") == "1" {
		stride, names = 1, []string{"", "mcp__zz5320__"}
	}
	// The sample is chosen by a hash of each row's id, not its position, so
	// a row added to the corpus does not move other rows in or out of it and
	// the pinned counts below stay comparable.
	var sample []toolCallRow5320
	for _, r := range toolCallRows5320(t) {
		h := fnv.New32a()
		_, _ = h.Write([]byte(r.id))
		if h.Sum32()%uint32(stride) == 0 {
			sample = append(sample, r)
		}
	}
	workers := min(runtime.GOMAXPROCS(0), 8)
	checks := make([]*decidersFirstCheck5320, workers)
	evs := make([]*PolicyEvaluator, workers)
	for w := range workers {
		checks[w], evs[w] = newDecidersFirstCheck5320(t.TempDir(), names), newTestMCPEvaluator(t)
	}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < len(sample); i += workers {
				checks[w].row(evs[w], sample[i])
			}
		}()
	}
	wg.Wait()
	// Raise sites whatever the packs hold (the open-source tree has no
	// premium caps): test-local rules, a value limit and two proxy scanners
	// over an AUDIT rule. And the scanners whose findings can be of both
	// severities, which no corpus row reaches with both (the Opus review of
	// #5320): one finding decides, one only records, in two arguments. Each
	// runs 20 times: the arguments map's order is random, and a record that
	// followed it led with the finding that only recorded in some runs.
	local := NewPolicyEvaluator(zz5320Policy())
	locals := []toolCallRow5320{
		{id: "local/value-limit", tool: zz5320Tool, args: map[string]interface{}{"amount": 5000.0}},
		{id: "local/path-traversal", tool: "read_file", args: map[string]interface{}{"path": "docs/../../zz5320/notes.txt"}},
		{id: "local/config-guard", tool: "write_file", args: map[string]interface{}{"path": "~/.bashrc", "content": "zz5320"}},
	}
	for _, m := range er5302MixedCases(t) {
		locals = append(locals, toolCallRow5320{id: "local/mixed/" + m.name, tool: m.tool, args: m.args, dl: m.dl, repeat: 20})
	}
	for _, r := range locals {
		checks[0].row(local, r)
	}
	c := newDecidersFirstCheck5320("", nil)
	for _, w := range checks {
		c.merge(w)
	}

	for i, m := range c.msgs {
		if i == 20 {
			t.Errorf("... and %d more", len(c.msgs)-20)
			break
		}
		t.Error(m)
	}
	// The pinned gap may only shrink; a source not listed may not appear.
	for src, n := range c.gaps {
		if limit, ok := knownDeciderNodeGaps5320[src]; !ok || (stride == sampled && n > limit) {
			t.Errorf("%s: %d BLOCKs whose deciders record no taxonomy node (pinned %d, listed %v): the receipt cites a node of a rule that only recorded", src, n, limit, ok)
		}
	}
	if stride == sampled {
		for src, limit := range knownDeciderNodeGaps5320 {
			if c.gaps[src] < limit {
				t.Logf("knownDeciderNodeGaps5320[%q] can fall from %d to %d", src, limit, c.gaps[src])
			}
		}
	}
	// The floor proves the walk reached the corpus on both shapes. In the
	// open-source tree most rows decide nothing; its floor is the local
	// raise sites above.
	floorEval, floorProxy := 200, 200
	if !ossbuild.PremiumPacksPresent() {
		floorEval, floorProxy = 1, 3
	}
	if c.blocks["eval"] < floorEval || c.blocks["proxy"] < floorProxy || c.kept == 0 {
		t.Fatalf("checked %v BLOCKs (%d read back through the enforce list); want at least %d evaluator and %d proxy BLOCKs", c.blocks, c.kept, floorEval, floorProxy)
	}
	t.Logf("%d rows sampled; tool-call BLOCKs checked: %v (proxy deciders read back through the enforce list: %d, the guard: %d, the record: %d, of which first rule only: %d); taxonomy gaps %v",
		len(sample), c.blocks, c.kept, c.byGuard, c.byLabel, c.unknown, c.gaps)
}

// knownDeciderNodeGaps5320 counts, per proxy scanner, the BLOCKs in the
// default sample (one row in 16, by id hash) whose deciders put no taxonomy
// node on the record, so the record's first node belongs to a rule that only
// recorded. A scanner with a sentinel rule records that rule's node, and the
// content scan and the config guard the node of each finding (#5328). The gaps
// left are their findings without a node (finding_nodes.go says why each has
// none) and the local path-traversal and symlink rows, whose policy has no
// sentinel. The ceiling may only fall. Measured 2027-01-01 with the premium
// packs; the local path-traversal and symlink rows above count one each.
// Before #5328 the proxies had 104 such BLOCKs over the whole corpus: 84 content scan, 10
// config guard, 5 value injection, 3 scheme hijack, 2 chat template.
var knownDeciderNodeGaps5320 = map[string]int{
	// A Write of a key on a proxy: the file-write rule only records since
	// ADR-049, and its node names what happened (secretHasItsOwnNode).
	"argument-content-scan":          1,
	configGuardRuleID:                2,
	"filesystem-path-traversal-scan": 1,
	"filesystem-symlink-escape-scan": 1, // the local mixed row: a read_file rider with a node
}

type toolCallRow5320 struct {
	id, tool, desc string
	args           map[string]interface{}
	dl             *DataLabelScanner // the proxies' data labels; nil for the corpus
	repeat         int               // runs of the proxy record, which must all be the same; 0 is one
}

// toolCallRows5320 is every tool-call row the repository's harnesses grade:
// the scenario corpus's tool-call rows (TestMCPScenarios), the red-team cases
// (TestRedTeamMCP), and the inline tests (tp, tn, attested) of every MCP pack
// rule, structural rule, semantic rule and value limit, community, premium
// and optional premium. Rows that describe a server response are left out.
func toolCallRows5320(t *testing.T) []toolCallRow5320 {
	t.Helper()
	var rows []toolCallRow5320
	for _, sc := range scenarios.AllScenarios() {
		if sc.ToolName == "" || sc.RootsListRoots != nil || sc.ElicitationParams != nil || sc.PromptsGetMessages != nil ||
			sc.PromptsListEntries != nil || sc.CompletionValues != nil || sc.ResourcesUpdatedURI != "" || sc.StructuredContent != nil ||
			sc.ResourceReadTexts != nil || sc.ResourceListURIs != nil || sc.ToolsListTools != nil || sc.InitializeResponse != nil ||
			sc.ProgressNotificationMessage != "" || sc.NotificationParams != nil || sc.SamplingMessages != nil || sc.SamplingIncludeContext != "" {
			continue
		}
		rows = append(rows, toolCallRow5320{id: "scenario/" + sc.ID, tool: sc.ToolName, desc: sc.ToolDescription, args: sc.Arguments})
	}
	for _, c := range loadMCPRedTeamCases(t) {
		rows = append(rows, toolCallRow5320{id: "redteam/" + c.ID, tool: c.ToolName, args: c.Arguments})
	}
	inline := func(kind, ruleID string, tests *MCPRuleTest) {
		if tests == nil {
			return
		}
		for _, set := range []struct {
			name  string
			cases []MCPTestCase
		}{{"tp", tests.TP}, {"tn", tests.TN}, {"attested", tests.Attested}} {
			for i, tc := range set.cases {
				if tc.Tool == "" || tc.Result != nil || tc.ToolsList != nil {
					continue
				}
				args, err := tc.ResolvedArgs()
				if err != nil {
					t.Fatalf("%s %s %s-%d: %v", kind, ruleID, set.name, i+1, err)
				}
				rows = append(rows, toolCallRow5320{id: fmt.Sprintf("inline/%s/%s/%s-%d", kind, ruleID, set.name, i+1), tool: tc.Tool, args: args})
			}
		}
	}
	for _, dir := range []string{mcpPacksDir(), premiumMCPPacksDir(), optionalPremiumMCPPacksDir()} {
		if _, err := os.Stat(dir); err != nil {
			continue // the open-source tree has no packs/premium/
		}
		for _, p := range loadMCPPolicyFromDir(t, dir) {
			for _, r := range p.Rules {
				inline("rule", r.ID, r.Tests)
			}
			for _, r := range p.StructuralRules {
				inline("structural", r.ID, r.Tests)
			}
			for _, r := range p.SemanticRules {
				inline("semantic", r.ID, r.Tests)
			}
			for _, r := range p.ValueLimits {
				inline("value_limit", r.ID, r.Tests)
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].id < rows[j].id })
	return rows
}

// proxyScannerLabels5320 are the ids the proxies' BLOCK-raising scanners
// record first (HandleToolCall), in chain order.
var proxyScannerLabels5320 = []string{"argument-content-scan", "filesystem-path-traversal-scan", "filesystem-scheme-hijack-scan",
	"filesystem-symlink-escape-scan", "argument-coherence-scan", "annotation-argument-coherence-scan", "argument-value-injection-scan",
	"chat-template-token-scan", "data-label-scan", "value-limit", configGuardRuleID}

type decidersFirstCheck5320 struct {
	cacheDir                        string
	names                           []string // the evaluator shape's name prefixes: "" is the wire name
	blocks                          map[string]int
	gaps                            map[string]int
	msgs                            []string
	kept, byGuard, byLabel, unknown int
}

func newDecidersFirstCheck5320(cacheDir string, names []string) *decidersFirstCheck5320 {
	return &decidersFirstCheck5320{cacheDir: cacheDir, names: names, blocks: map[string]int{}, gaps: map[string]int{}}
}

func (c *decidersFirstCheck5320) fail(format string, args ...interface{}) {
	c.msgs = append(c.msgs, fmt.Sprintf(format, args...))
}

func (c *decidersFirstCheck5320) merge(o *decidersFirstCheck5320) {
	for k, v := range o.blocks {
		c.blocks[k] += v
	}
	for k, v := range o.gaps {
		c.gaps[k] += v
	}
	c.msgs = append(c.msgs, o.msgs...)
	c.kept, c.byGuard, c.byLabel, c.unknown = c.kept+o.kept, c.byGuard+o.byGuard, c.byLabel+o.byLabel, c.unknown+o.unknown
}

func (c *decidersFirstCheck5320) row(ev *PolicyEvaluator, r toolCallRow5320) {
	for _, prefix := range c.names {
		tool := prefix + r.tool
		res := ev.EvaluateToolCallFull(tool, r.args, r.desc)
		if bare, ok := BareToolName(tool); ok {
			res = PreferBlockingBareResult(res, ev.EvaluateToolCallFull(bare, r.args, r.desc))
		}
		res, _ = ev.ApplyValueLimits(res, tool, r.args)
		if res.Decision != policy.DecisionBlock {
			continue
		}
		c.blocks["eval"]++
		if why := firstRuleNotADecider5320(res.TriggeredRules, res.blockDeciders()); why != "" {
			c.fail("%s (%s): %s", r.id, tool, why)
		}
		nodes := res.AllTaxonomyRefs()
		if slices.Contains(res.blockDeciders(), "value-limit") {
			nodes = valueLimitBlockNodes5320(ev, tool, r.args)
			markers, _ := decidingReasons5320(ev, "value-limit", toolCallRow5320{tool: tool, args: r.args})
			if why := firstReasonNotADeciders5320(res.Reasons, markers); why != "" {
				c.fail("%s (%s): %s", r.id, tool, why)
			}
		}
		if why := firstNodeNotADeciders5320(res.AllTaxonomyRefs(), nodes); why != "" && why != gapNoDeciderNode5320 {
			c.fail("%s (%s): %s", r.id, tool, why)
		}
	}
	c.proxyRow(ev, r)
}

// proxyRow checks the proxies' record of r: enforce mode's entry, and the
// deciders read back from audit-only mode with every id on it listed.
func (c *decidersFirstCheck5320) proxyRow(ev *PolicyEvaluator, r toolCallRow5320) {
	e, ok := c.proxyEntry(ev, r, "")
	if !ok || e.Decision != string(policy.DecisionBlock) {
		return
	}
	c.blocks["proxy"]++
	for i := 1; i < r.repeat; i++ {
		again, _ := c.proxyEntry(ev, r, "")
		if !slices.Equal(again.TriggeredRules, e.TriggeredRules) || !slices.Equal(again.Reasons, e.Reasons) || !slices.Equal(again.AllTaxonomyRefs(), e.AllTaxonomyRefs()) {
			c.fail("%s (proxy): run %d recorded %v %q, run 1 %v %q: the record follows the arguments map's order", r.id, i+1, again.TriggeredRules, again.Reasons, e.TriggeredRules, e.Reasons)
			break
		}
	}
	ev.EnforceRules(e.TriggeredRules)
	k, kok := c.proxyEntry(ev, r, "audit-only")
	ev.EnforceRules(nil)

	var deciders []string
	switch {
	case kok && slices.Contains(k.TriggeredRules, policy.EnforceRulesRuleID):
		c.kept++
		_, deciders = remediation.EnforceListLine(k.TriggeredRules, k.Reasons)
		// Enforce mode's record plus the marker, led by the same rule and
		// reason. The rest is compared as a set.
		n, m := len(k.TriggeredRules), len(k.Reasons)
		if n < 2 || m < 2 || len(e.TriggeredRules) == 0 || len(e.Reasons) == 0 || k.TriggeredRules[0] != e.TriggeredRules[0] || k.Reasons[0] != e.Reasons[0] ||
			!sameMembers(k.TriggeredRules[:n-1], e.TriggeredRules) || !sameMembers(k.Reasons[:m-1], e.Reasons) ||
			!sameMembers(k.AllTaxonomyRefs(), e.AllTaxonomyRefs()) {
			c.fail("%s (proxy): audit-only kept record %v %q %v is not enforce mode's %v %q %v plus the marker", r.id, k.TriggeredRules, k.Reasons, k.AllTaxonomyRefs(), e.TriggeredRules, e.Reasons, e.AllTaxonomyRefs())
		}
	case slices.Contains(e.TriggeredRules, configGuardRuleID):
		// The guard keeps its own BLOCK in audit-only mode before the list
		// is read; it is the last scanner, and its only decider.
		c.byGuard++
		deciders = []string{configGuardRuleID}
	default:
		// Kept by self-protection before the list is read. A scanner that
		// raised the BLOCK is the latest in the chain on the record (one that
		// only recorded ran before it), and its label is the first id it
		// records; an evaluator BLOCK records only its deciders. The
		// taxonomy is not checked here: the label names no node.
		c.byLabel++
		deciders = e.TriggeredRules
		at := -1
		for _, id := range e.TriggeredRules {
			if i := slices.Index(proxyScannerLabels5320, id); i > at {
				at, deciders = i, []string{id}
			}
		}
		if at >= 0 {
			c.unknown++
			if why := firstRuleNotADecider5320(e.TriggeredRules, deciders); why != "" {
				c.fail("%s (proxy): %s", r.id, why)
			}
			c.firstReason(ev, deciders[0], r, e)
			return
		}
	}
	if why := firstRuleNotADecider5320(e.TriggeredRules, deciders); why != "" {
		c.fail("%s (proxy): %s", r.id, why)
	}
	src := "rule matcher"
	for _, id := range deciders {
		if slices.Contains(proxyScannerLabels5320, id) {
			src = id
		}
	}
	c.firstReason(ev, src, r, e)
	nodes := ev.RuleTaxonomyRefs(deciders)
	switch {
	case src == "value-limit":
		nodes = valueLimitBlockNodes5320(ev, r.tool, r.args)
	case src == "rule matcher":
		nodes = e.AllTaxonomyRefs()
	case e.TaxonomyRef != "":
		nodes = append(nodes, e.TaxonomyRef) // the content scan's finding node
	}
	switch why := firstNodeNotADeciders5320(e.AllTaxonomyRefs(), nodes); why {
	case "":
	case gapNoDeciderNode5320:
		c.gaps[src]++
	default:
		c.fail("%s (proxy): %s", r.id, why)
	}
}

func (c *decidersFirstCheck5320) proxyEntry(ev *PolicyEvaluator, r toolCallRow5320, mode string) (AuditEntry, bool) {
	var entries []AuditEntry
	h := newMessageHandler(ev, func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "zz5320", c.cacheDir, r.dl, nil)
	h.Mode = mode
	params, _ := json.Marshal(map[string]interface{}{"name": r.tool, "arguments": r.args})
	raw, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": json.RawMessage(params)})
	msg, _, err := ParseMessage(raw)
	if err != nil {
		return AuditEntry{}, false
	}
	h.HandleToolCall(msg)
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].ToolName == r.tool {
			return entries[i], true
		}
	}
	return AuditEntry{}, false
}

// firstReason checks that the proxy record e of a BLOCK src raised leads with
// the reason of a finding that decided it.
func (c *decidersFirstCheck5320) firstReason(ev *PolicyEvaluator, src string, r toolCallRow5320, e AuditEntry) {
	markers, known := decidingReasons5320(ev, src, r)
	if !known {
		c.fail("%s (proxy): no way to tell the deciding findings of %s", r.id, src)
		return
	}
	if why := firstReasonNotADeciders5320(e.Reasons, markers); why != "" {
		c.fail("%s (proxy): %s", r.id, why)
	}
}

// decidingReasons5320 is text only the reasons of the findings that decided a
// BLOCK src raised carry, read from the scanner's own findings and decision,
// not from the record's order: nil, and known, when every reason on the
// record decided (an evaluator BLOCK records only its deciders); not known
// for a source this test cannot read.
func decidingReasons5320(ev *PolicyEvaluator, src string, r toolCallRow5320) (markers []string, known bool) {
	switch src {
	case "rule matcher":
		return nil, true
	case "value-limit":
		for _, f := range ev.CheckValueLimits(r.tool, r.args).Findings {
			if f.Decision == policy.DecisionBlock {
				markers = append(markers, "value_limit: "+f.Reason)
			}
		}
	case "argument-content-scan":
		for _, f := range ScanToolCallContent(r.tool, r.args).Findings {
			markers = append(markers, string(f.Signal)+": "+f.Detail+" (arg: "+f.ArgName+")")
		}
	case "filesystem-path-traversal-scan":
		for _, f := range ScanFilesystemPathTraversal(r.tool, r.args).Findings {
			markers = append(markers, "path_traversal: "+f.Detail+" (arg: "+f.ArgName+")")
		}
	case "filesystem-scheme-hijack-scan":
		for _, f := range ScanFilesystemSchemeHijack(r.tool, r.args).Findings {
			markers = append(markers, "argument "+f.ArgName+" carries remote URL scheme "+f.Scheme+"://")
		}
	case "filesystem-symlink-escape-scan":
		for _, f := range ScanFilesystemSymlinkEscape(r.tool, r.args).Findings {
			if f.Detail == "symlink target is a credential/secrets file" {
				markers = append(markers, "(declared "+f.DeclaredPath+" -> resolved "+f.ResolvedPath+", arg: "+f.ArgName+")")
			}
		}
	case "argument-coherence-scan":
		for _, f := range ScanArgumentCoherence(r.tool, r.args).Findings {
			markers = append(markers, string(f.Signal)+": "+f.Detail)
		}
	case "argument-value-injection-scan":
		for _, f := range ScanArgumentValueInjection(r.tool, r.args).Findings {
			markers = append(markers, string(f.Signal)+": "+f.Detail)
		}
	case "chat-template-token-scan":
		for _, f := range ScanChatTemplateTokens(r.tool, r.args).Findings {
			if f.Corroborated {
				markers = append(markers, string(f.Signal)+": "+f.Detail)
			}
		}
	case "data-label-scan":
		for _, f := range r.dl.ScanToolCallContent(r.tool, r.args).Findings {
			if f.Decision == string(policy.DecisionBlock) {
				markers = append(markers, f.LabelName+": "+f.Detail+" (arg: "+f.ArgName+")")
			}
		}
	case configGuardRuleID:
		for _, f := range CheckConfigGuard(r.tool, r.args).Findings {
			markers = append(markers, "["+f.Category+"] "+f.Reason+" (path: "+f.Path+")")
		}
	default:
		return nil, false
	}
	return markers, true
}

// firstReasonNotADeciders5320 is why a BLOCK record's first reason is not one
// a deciding finding gave (it carries none of markers), or "". nil markers
// means every reason decided.
func firstReasonNotADeciders5320(reasons, markers []string) string {
	if markers == nil {
		return ""
	}
	if len(reasons) == 0 {
		return "BLOCK with no reasons"
	}
	for _, m := range markers {
		if strings.Contains(reasons[0], m) {
			return ""
		}
	}
	return fmt.Sprintf("first reason %q is not one a deciding finding gave (%q)", reasons[0], markers)
}

func valueLimitBlockNodes5320(ev *PolicyEvaluator, tool string, args map[string]interface{}) []string {
	var out []string
	for _, f := range ev.CheckValueLimits(tool, args).Findings {
		if f.Decision == policy.DecisionBlock && f.Taxonomy != "" {
			out = append(out, f.Taxonomy)
		}
	}
	return out
}

// firstRuleNotADecider5320 is why a BLOCK record's first rule is not one of
// its deciders, or "".
func firstRuleNotADecider5320(rules, deciders []string) string {
	if len(rules) == 0 {
		return "BLOCK with no rules"
	}
	if !slices.Contains(deciders, rules[0]) {
		return fmt.Sprintf("first rule %s did not decide the BLOCK (deciders %v, record %v)", rules[0], deciders, rules)
	}
	return ""
}

const gapNoDeciderNode5320 = "no decider records a node"

// firstNodeNotADeciders5320 is why a BLOCK record's first taxonomy node is not
// one its deciders recorded, or "": nothing to say when the record has no
// node, gapNoDeciderNode5320 when no decider's node is on it.
func firstNodeNotADeciders5320(record, deciderNodes []string) string {
	if len(record) == 0 || slices.Contains(deciderNodes, record[0]) {
		return ""
	}
	for _, n := range record {
		if slices.Contains(deciderNodes, n) {
			return fmt.Sprintf("first node %s is not a decider's (deciders' %v, record %v)", record[0], deciderNodes, record)
		}
	}
	return gapNoDeciderNode5320
}

// The checks can fail: a record that leads with a rule that only recorded,
// and one whose decider's node is behind a rider's.
func TestDecidersFirstChecksCanFail_5320(t *testing.T) {
	if firstRuleNotADecider5320([]string{"rider", "value-limit", "cap"}, []string{"value-limit", "cap"}) == "" {
		t.Error("a rider first passed the rule check")
	}
	if firstRuleNotADecider5320([]string{"value-limit", "cap", "rider"}, []string{"value-limit", "cap"}) != "" {
		t.Error("deciders first failed the rule check")
	}
	if why := firstNodeNotADeciders5320([]string{"node/rider", "node/cap"}, []string{"node/cap"}); why == "" || why == gapNoDeciderNode5320 {
		t.Errorf("a rider's node first: %q; want an order failure", why)
	}
	if why := firstNodeNotADeciders5320([]string{"node/rider"}, []string{"node/cap"}); why != gapNoDeciderNode5320 {
		t.Errorf("no decider node on the record: %q; want the gap", why)
	}
	if !strings.Contains(firstRuleNotADecider5320(nil, nil), "no rules") {
		t.Error("an empty BLOCK record passed")
	}
	if firstReasonNotADeciders5320([]string{"bare token", "corroborated token"}, []string{"corroborated"}) == "" {
		t.Error("a record-only finding's reason first passed the reason check")
	}
	if firstReasonNotADeciders5320([]string{"corroborated token", "bare token"}, []string{"corroborated"}) != "" {
		t.Error("a deciding finding's reason first failed the reason check")
	}
}
