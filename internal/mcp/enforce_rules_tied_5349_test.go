package mcp

import (
	"hash/fnv"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/policy/remediation"
)

// #5349: in audit-only mode with an enforce list, a tool call under a
// server-prefixed name (mcp__<server>__<tool>) was kept as BLOCK by a listed
// rule that fired only in the bare-name reading, but the record's rule list
// did not name it: the wire reading's record is kept on a tie
// (PreferBlockingBareResult, tiedBlock) and only the deciders gained the bare
// reading's. The record then credited the BLOCK to a rule the enforce-list
// line does not name. A listed rule another reading decided now leads the
// kept record, with its reason and its node, as the shell's tie does (#5374).

// er5349Verdict is the verdict of the evaluator's surfaces: the hook's tool
// path, mcp-eval and shield-server read the wire name, then the bare name of
// an mcp__ name (PreferBlockingBareResult), then value_limits, then the mode
// (ApplyModeKeepingSelfProtection).
func er5349Raw(ev *PolicyEvaluator, tool string, args map[string]interface{}) MCPEvalResult {
	r := ev.EvaluateToolCall(tool, args)
	if bare, ok := BareToolName(tool); ok {
		r = PreferBlockingBareResult(r, ev.EvaluateToolCall(bare, args))
	}
	r, _ = ev.ApplyValueLimits(r, tool, args)
	return r
}

// The issue's rows, on the community packs: a read of a known_hosts file in
// an .ssh folder, mcp-sec-block-ssh-dir-read listed. The folder is not under
// /home: the self-protection keep resolves path arguments on this machine's
// filesystem, and on macOS /home is the automounter's.
func TestKeptBareNameBlock_NamesTheListedRule_5349(t *testing.T) {
	const listed, broad = "mcp-sec-block-ssh-dir-read", "mcp-struct-block-credential-path-access"
	args := map[string]interface{}{"path": "/zz5349/u/.s" + "sh/known_hosts"}
	ev := newTestMCPEvaluator(t)
	node := ev.RuleTaxonomyRefs([]string{listed})
	if len(node) != 1 {
		t.Fatalf("setup: %s has taxonomy %v; want one node", listed, node)
	}
	for _, tool := range []string{"read_file", "mcp__fs__read_file"} {
		t.Run(tool, func(t *testing.T) {
			ev.EnforceRules(nil)
			raw := er5349Raw(ev, tool, args)
			enf := ev.ApplyModeKeepingSelfProtection(raw, "enforce", tool, args)
			if enf.Decision != policy.DecisionBlock || !slices.Contains(enf.TriggeredRules, broad) {
				t.Fatalf("setup, enforce: %s %v; want BLOCK naming %s", enf.Decision, enf.TriggeredRules, broad)
			}
			ev.EnforceRules([]string{listed})
			got := ev.ApplyModeKeepingSelfProtection(raw, "audit-only", tool, args)
			if got.Decision != policy.DecisionBlock || got.OriginalDecision != "" {
				t.Fatalf("audit-only, %s listed: %s (original %q) %v; want a kept BLOCK", listed, got.Decision, got.OriginalDecision, got.TriggeredRules)
			}
			if len(got.TriggeredRules) == 0 || got.TriggeredRules[0] != listed || got.TriggeredRules[len(got.TriggeredRules)-1] != policy.EnforceRulesRuleID {
				t.Errorf("kept record %v; want %s first and the marker last", got.TriggeredRules, listed)
			}
			if !slices.Contains(got.TriggeredRules, broad) {
				t.Errorf("kept record %v; want enforce mode's %s kept on it", got.TriggeredRules, broad)
			}
			if len(got.Reasons) == 0 || got.Reasons[0] == "" || strings.Contains(got.Reasons[0], "enforce list") {
				t.Errorf("kept reasons %q; want the listed rule's own reason first", got.Reasons)
			}
			if refs := got.AllTaxonomyRefs(); len(refs) == 0 || refs[0] != node[0] {
				t.Errorf("kept taxonomy %v; want %s's node %s first", refs, listed, node[0])
			}
			// The record's ids and the enforce-list line agree.
			if _, ids := remediation.EnforceListLine(got.TriggeredRules, got.Reasons); !slices.Equal(ids, []string{listed}) {
				t.Errorf("enforce-list line names %v; want [%s]", ids, listed)
			}
			// Enforce mode's record is untouched by the list and by the fix.
			if again := ev.ApplyModeKeepingSelfProtection(raw, "enforce", tool, args); !slices.Equal(again.TriggeredRules, enf.TriggeredRules) || !slices.Equal(again.AllTaxonomyRefs(), enf.AllTaxonomyRefs()) {
				t.Errorf("enforce mode with the list: %v %v; without %v %v", again.TriggeredRules, again.AllTaxonomyRefs(), enf.TriggeredRules, enf.AllTaxonomyRefs())
			}
			// Control: the wire reading's own rule listed keeps the record
			// as it was, plus the marker.
			ev.EnforceRules([]string{broad})
			own := ev.ApplyModeKeepingSelfProtection(raw, "audit-only", tool, args)
			if own.Decision != policy.DecisionBlock || !slices.Equal(own.TriggeredRules, append(slices.Clone(enf.TriggeredRules), policy.EnforceRulesRuleID)) {
				t.Errorf("audit-only, %s listed: %s %v; want enforce mode's record %v, then the marker", broad, own.Decision, own.TriggeredRules, enf.TriggeredRules)
			}
		})
	}
	ev.EnforceRules(nil)
}

// The proxies read the name the MCP server advertises, never Claude Code's
// mcp__ spelling, and have no bare-name reading: the same read through
// HandleToolCall under read_file names the listed rule, which fired in the one
// reading there is. And the mcp__ spelling, should a proxy ever be sent it,
// is read as written: the listed rule names bare tools, so it does not fire,
// nothing listed decides, and audit-only lowers the BLOCK. Pinned so the
// issue's "not checked" line stays checked.
func TestProxyToolCall_KeptBlockNamesTheListedRule_5349(t *testing.T) {
	const listed = "mcp-sec-block-ssh-dir-read"
	ev := newTestMCPEvaluator(t)
	ev.EnforceRules([]string{listed})
	args := map[string]interface{}{"path": "/zz5349/u/.s" + "sh/known_hosts"}
	c := newDecidersFirstCheck5320(t.TempDir(), nil)
	e, ok := c.proxyEntry(ev, toolCallRow5320{id: "5349/read_file", tool: "read_file", args: args}, "audit-only")
	if !ok || e.Decision != string(policy.DecisionBlock) || len(e.TriggeredRules) == 0 || e.TriggeredRules[0] != listed ||
		!slices.Contains(e.TriggeredRules, policy.EnforceRulesRuleID) {
		t.Errorf("proxy, read_file: %+v; want a kept BLOCK led by %s", e, listed)
	}
	e, ok = c.proxyEntry(ev, toolCallRow5320{id: "5349/mcp__", tool: "mcp__fs__read_file", args: args}, "audit-only")
	if !ok || e.Decision != string(policy.DecisionAudit) || slices.Contains(e.TriggeredRules, listed) || slices.Contains(e.TriggeredRules, policy.EnforceRulesRuleID) {
		t.Errorf("proxy, mcp__fs__read_file: %s (original %q) %v; want AUDIT, the listed rule not fired", e.Decision, e.OriginalDecision, e.TriggeredRules)
	}
}

// The ratchet: over the tool-call rows the repository grades
// (toolCallRows5320), each read under its own name and, for a name without
// the prefix, under mcp__zz5349__<name> (the bare-name reading), every BLOCK
// enforce mode makes is put through audit-only mode with every third rule id
// an enforce-mode BLOCK names listed, from each offset. A kept record must
// name every rule its enforce-list line names, lead with a rule that decided
// the BLOCK, and, when it leads with a rule another reading decided, lead its
// taxonomy with that rule's declared node.
//
// One row in sixteen by default, as TestEveryToolCallBlockLeadsWithItsDeciders_5320
// samples (by a hash of its id, so added rows do not move others);
// AGENTSHIELD_5349_FULL_SWEEP=1 reads every row.
func TestEveryKeptToolCallBlockNamesItsListedRules_5349(t *testing.T) {
	stride := uint32(16)
	if os.Getenv("AGENTSHIELD_5349_FULL_SWEEP") == "1" {
		stride = 1
	}
	type call struct {
		id, tool string
		args     map[string]interface{}
	}
	var calls []call
	for _, r := range toolCallRows5320(t) {
		h := fnv.New32a()
		_, _ = h.Write([]byte(r.id))
		if h.Sum32()%stride != 0 {
			continue
		}
		calls = append(calls, call{r.id, r.tool, r.args})
		if !strings.HasPrefix(r.tool, "mcp__") {
			calls = append(calls, call{r.id + "/mcp__", "mcp__zz5349__" + r.tool, r.args})
		}
	}
	ev := newTestMCPEvaluator(t)
	raws := make([]MCPEvalResult, len(calls))
	seen := map[string]bool{}
	for i, c := range calls {
		raws[i] = er5349Raw(ev, c.tool, c.args)
		if raws[i].Decision == policy.DecisionBlock {
			for _, id := range raws[i].TriggeredRules {
				seen[id] = true
			}
		}
	}
	var all []string
	for id := range seen {
		all = append(all, id)
	}
	slices.Sort(all)
	lists := make([][]string, 3)
	for i, id := range all {
		lists[i%3] = append(lists[i%3], id)
	}

	var blocks, kept, fromTie, bad int
	report := func(format string, args ...interface{}) {
		bad++
		if bad <= 20 {
			t.Errorf(format, args...)
		}
	}
	for _, list := range lists {
		ev.EnforceRules(list)
		for i, c := range calls {
			raw := raws[i]
			if raw.Decision != policy.DecisionBlock {
				continue
			}
			blocks++
			// The list's half of the mode (applyModeKeepingEnforced), not
			// the self-protection keep before it: that keep resolves path
			// arguments on this machine's filesystem, and on macOS a corpus
			// path under /home reaches the automounter, which can hang. A BLOCK
			// the keep holds is led by its lead and carries no marker anyway.
			got := ev.applyModeKeepingEnforced(raw, "audit-only")
			if !slices.Contains(got.TriggeredRules, policy.EnforceRulesRuleID) {
				continue
			}
			kept++
			_, ids := remediation.EnforceListLine(got.TriggeredRules, got.Reasons)
			if len(ids) == 0 {
				report("%s %s: kept record %v carries no enforce-list line", c.id, c.tool, got.TriggeredRules)
				continue
			}
			for _, id := range ids {
				if !slices.Contains(got.TriggeredRules, id) {
					report("%s %s: kept record %v does not name the listed rule %s its enforce-list line names", c.id, c.tool, got.TriggeredRules, id)
					break
				}
			}
			lead := got.TriggeredRules[0]
			if lead != policy.SelfProtectRuleID && !slices.Contains(got.blockDeciders(), lead) {
				report("%s %s: kept record %v leads with %s, which did not decide it (deciders %v)", c.id, c.tool, got.TriggeredRules, lead, got.blockDeciders())
			}
			if !slices.Contains(raw.TriggeredRules, lead) {
				fromTie++
				if node := ev.RuleTaxonomyRefs([]string{lead}); len(node) > 0 {
					if refs := got.AllTaxonomyRefs(); len(refs) == 0 || refs[0] != node[0] {
						report("%s %s: kept record led by %s has taxonomy %v; want its node %s first", c.id, c.tool, lead, refs, node[0])
					}
				}
			}
		}
	}
	ev.EnforceRules(nil)
	if bad > 20 {
		t.Errorf("... %d records in all", bad)
	}
	// Positive controls: kept BLOCKs, and (with the premium packs, whose
	// rows reach it in the default sample) kept BLOCKs a listed rule decided
	// only in a reading a tie dropped, the issue's shape.
	if blocks < 100 || kept == 0 || ossbuild.PremiumPacksPresent() && fromTie == 0 {
		t.Fatalf("checked %d BLOCKs over %d calls, %d kept, %d by a rule another reading decided; the sweep must reach both", blocks, len(calls), kept, fromTie)
	}
	t.Logf("%d calls (one row in %d, each also under an mcp__ name), %d ids listed a third at a time; %d BLOCKs read in audit-only mode, %d kept, %d led by a listed rule another reading decided; %d records break the receipt", len(calls), stride, len(all), blocks, kept, fromTie, bad)
}
