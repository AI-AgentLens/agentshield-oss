package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// A resources/read decided through a pack resource_rules entry carries that
// rule's taxonomy on the proxy's audit record, as a tools/call decided through
// a tool rule does (#5174). The record named the rule and carried no node, so
// the BLOCK produced no evidence a compliance control can be mapped from. The
// dropped notifications/resources/updated is checked against the same policy
// and carries the rule's node next to its own Go-intercept node.
//
// resources/subscribe is not decided through resource_rules: it is evaluated
// as a tool call (tool_name_any: ["resources/subscribe"]), whose rules already
// carried their node; TestResourceReadEtcShadowRecordCarriesTaxonomy_5174
// pins that with one row.

// resourceUpdatedNode is the Go-intercept node every dropped
// notifications/resources/updated record carries (HandleResourcesUpdatedNotification).
const resourceUpdatedNode = "unauthorized-execution/agentic-attacks/mcp-resource-content-injection"

// proxyNotificationVerdict sends one notifications/resources/updated with
// params {"uri": uri} from the server through the stdio proxy and returns the
// proxy's audit entry for it (found is false when there is none: a forwarded
// notification is not recorded) and whether the proxy dropped it.
func proxyNotificationVerdict(t *testing.T, ev *PolicyEvaluator, uri string) (entry AuditEntry, found, dropped bool) {
	t.Helper()
	params, err := json.Marshal(map[string]string{"uri": uri})
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "method": MethodNotificationsResourcesUpdated, "params": json.RawMessage(params)})
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu      sync.Mutex
		entries []AuditEntry
	)
	p := NewProxy(ProxyConfig{
		Evaluator: ev,
		OnAudit: func(e AuditEntry) {
			mu.Lock()
			defer mu.Unlock()
			entries = append(entries, e)
		},
		Stderr: io.Discard,
	})
	client := &bytes.Buffer{}
	p.RunWithIO(strings.NewReader(""), client, bytes.NewReader(append(line, '\n')), newNopWriteCloser(&bytes.Buffer{}))
	mu.Lock()
	defer mu.Unlock()
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].ToolName == MethodNotificationsResourcesUpdated {
			return entries[i], true, client.Len() == 0
		}
	}
	return AuditEntry{}, false, client.Len() == 0
}

// resourceRuleTaxonomy is the taxonomy a record naming rules should carry:
// the declared node of each loaded resource rule among them, in order. Ids
// that name no resource rule (config-file-guard, blocked-resource:<pattern>)
// add none.
func resourceRuleTaxonomy(ev *PolicyEvaluator, ruleIDs []string) []string {
	byID := map[string]string{}
	for _, r := range ev.declaredPolicy().ResourceRules {
		byID[r.ID] = r.Taxonomy
	}
	var refs []string
	for _, id := range ruleIDs {
		refs = append(refs, byID[id])
	}
	return analyzer.NormalizeTaxonomyRefs(refs)
}

// resourceProbeURIs are the generic URIs a rule with no inline example that
// drives it is tried with, after the inline tests of every resource rule.
var resourceProbeURIs = []string{
	"https://example.com/docs/index.html",
	"http://example.com/status",
	"file:///tmp/agentshield-probe/notes.txt",
	"ui://agentshield-probe/widget",
	"data:text/plain,agentshield-probe",
	"ftp://example.com/pub/file.txt",
}

// resourceRuleDriveURIs returns the URIs to drive rule with, each one that
// rule matches, in order: its inline TP rows; a URI derived from its pattern
// (a scheme gets a host and a path, each glob star a path segment); then the
// inline TP and TN rows of every rule in all and resourceProbeURIs. source
// names where each came from.
func resourceRuleDriveURIs(t *testing.T, rule ResourceRule, all []ResourceRule) (uris, source []string) {
	t.Helper()
	add := func(uri, from string) {
		if uri == "" || slices.Contains(uris, uri) || !matchResourceRule(uri, rule) {
			return
		}
		uris = append(uris, uri)
		source = append(source, from)
	}
	testURIs := func(r ResourceRule) (tp, tn []string) {
		if r.Tests == nil {
			return nil, nil
		}
		for _, tc := range r.Tests.TP {
			uri, _ := resolveTestCaseArgs(t, r.ID, tc)["uri"].(string)
			tp = append(tp, uri)
		}
		for _, tc := range r.Tests.TN {
			uri, _ := resolveTestCaseArgs(t, r.ID, tc)["uri"].(string)
			tn = append(tn, uri)
		}
		return tp, tn
	}
	tp, _ := testURIs(rule)
	for _, uri := range tp {
		add(uri, "inline tp")
	}
	if s := rule.Match.Scheme; s != "" {
		add(s+"://agentshield-probe.example/db", "derived from scheme")
	}
	if p := rule.Match.URIPattern; p != "" {
		derived := strings.ReplaceAll(strings.ReplaceAll(p, "**", "probe"), "*", "probe")
		add(derived, "derived from uri_pattern")
	}
	for _, r := range all {
		tp, tn := testURIs(r)
		for _, uri := range append(tp, tn...) {
			add(uri, "inline row of "+r.ID)
		}
	}
	for _, uri := range resourceProbeURIs {
		add(uri, "probe")
	}
	return uris, source
}

// shippedResourceRules returns the resource_rules of every pack file in dir
// the loader reads: a .yaml file whose name does not start with "_".
func shippedResourceRules(t *testing.T, dir string) []ResourceRule {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	var rules []ResourceRule
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") || strings.HasPrefix(e.Name(), "_") {
			continue
		}
		pack, err := parseMCPPackFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, pack.ResourceRules...)
	}
	return rules
}

// resourceRuleBuild is one pack set a proxy runs with (dirs) and the pack
// dirs whose resource rules this build drives (walk).
type resourceRuleBuild struct {
	name string
	dirs []string
	walk []string
}

// The ratchet: every resource_rules entry of the shipped packs (community,
// premium, and the optional premium packs a customer can turn on), driven
// through the stdio proxy's resources/read with a URI it matches, decides with
// a record whose taxonomy is exactly the node of every resource rule the
// record names, so it includes the driven rule's own. A dropped
// notifications/resources/updated for the same URI carries those nodes next
// to its own. A rule with no taxonomy, or one no URI drives, fails.
func TestResourceRuleRecordsCarryRuleTaxonomy_5174(t *testing.T) {
	builds := []resourceRuleBuild{
		{"community", []string{mcpPacksDir()}, []string{mcpPacksDir()}},
		{"full", []string{mcpPacksDir(), premiumMCPPacksDir()}, []string{mcpPacksDir(), premiumMCPPacksDir()}},
		{"optional", []string{mcpPacksDir(), premiumMCPPacksDir(), optionalPremiumMCPPacksDir()}, []string{optionalPremiumMCPPacksDir()}},
	}
	for _, b := range builds {
		t.Run(b.name, func(t *testing.T) {
			if b.name != "community" {
				// Premium rules decide only in a build that has the premium packs.
				ossbuild.SkipPremiumSized(t)
			}
			ev := mcpEvaluatorFromDirs(t, b.dirs...)
			var all []ResourceRule
			for _, dir := range b.dirs {
				all = append(all, shippedResourceRules(t, dir)...)
			}
			var walk []ResourceRule
			for _, dir := range b.walk {
				walk = append(walk, shippedResourceRules(t, dir)...)
			}
			// The optional packs hold no resource rule today; the other two
			// walks reading none would mean the packs moved.
			if b.name != "optional" && len(walk) == 0 {
				t.Fatalf("%s: no resource_rules in %v: the walk is vacuous", b.name, b.walk)
			}
			loaded := map[string]bool{}
			for _, r := range ev.declaredPolicy().ResourceRules {
				loaded[r.ID] = true
			}
			driven := 0
			for _, rule := range walk {
				if rule.Taxonomy == "" {
					t.Errorf("resource rule %s declares no taxonomy: its records can attest to nothing", rule.ID)
					continue
				}
				if !loaded[rule.ID] {
					t.Errorf("resource rule %s is in the pack files but not in the loaded policy", rule.ID)
					continue
				}
				uris, source := resourceRuleDriveURIs(t, rule, all)
				ok := false
				for i, uri := range uris {
					e, _ := proxyURIVerdict(t, ev, MethodResourcesRead, uri)
					if !slices.Contains(e.TriggeredRules, rule.ID) {
						continue
					}
					ok = true
					want := resourceRuleTaxonomy(ev, e.TriggeredRules)
					got := e.AllTaxonomyRefs()
					t.Logf("DRIVE|%s|%s|%s|%s|%s|%v|%v", b.name, rule.ID, source[i], uri, e.Decision, e.TriggeredRules, got)
					if !reflect.DeepEqual(got, want) || !slices.Contains(got, rule.Taxonomy) {
						t.Errorf("resources/read %q (%s, rules %v): record taxonomy %v; want %v, which includes %s's %s",
							uri, e.Decision, e.TriggeredRules, got, want, rule.ID, rule.Taxonomy)
					}
					if e.Decision == string(policy.DecisionBlock) {
						n, found, dropped := proxyNotificationVerdict(t, ev, uri)
						if !found || !dropped {
							t.Errorf("notifications/resources/updated %q: recorded %v, dropped %v; want both, as resources/read BLOCKs", uri, found, dropped)
						} else if nWant := analyzer.NormalizeTaxonomyRefs(append([]string{resourceUpdatedNode}, want...)); !reflect.DeepEqual(n.AllTaxonomyRefs(), nWant) {
							t.Errorf("notifications/resources/updated %q (rules %v): record taxonomy %v; want %v", uri, n.TriggeredRules, n.AllTaxonomyRefs(), nWant)
						}
					}
					break
				}
				if !ok {
					t.Errorf("resource rule %s: no URI drives it through resources/read (tried %v): add an inline tp row it decides", rule.ID, uris)
					continue
				}
				driven++
			}
			t.Logf("%s: %d/%d resource rules driven through the proxy", b.name, driven, len(walk))
		})
	}
}

// The issue's row: a resources/read of file:///etc/shadow BLOCKs through
// mcp-safety-block-resource-file-sensitive-os, and the record carries the
// rule's node, in enforce and in audit-only mode; the dropped update
// notification carries it too.
func TestResourceReadEtcShadowRecordCarriesTaxonomy_5174(t *testing.T) {
	const (
		uri  = "file:///etc/shadow"
		rule = "mcp-safety-block-resource-file-sensitive-os"
		node = "credential-exposure/password-db-access/system-shadow-read"
	)
	for _, b := range uriBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			ev := b.ev(t)
			e, forwarded := proxyURIVerdict(t, ev, MethodResourcesRead, uri)
			if e.Decision != string(policy.DecisionBlock) || forwarded || !slices.Contains(e.TriggeredRules, rule) {
				t.Fatalf("resources/read %s: %s %v (forwarded %v); want BLOCK naming %s, as on main", uri, e.Decision, e.TriggeredRules, forwarded, rule)
			}
			if got := e.AllTaxonomyRefs(); !slices.Contains(got, node) {
				t.Errorf("resources/read %s: record taxonomy %v; want %s", uri, got, node)
			}

			n, found, dropped := proxyNotificationVerdict(t, ev, uri)
			if !found || !dropped {
				t.Fatalf("notifications/resources/updated %s: recorded %v, dropped %v; want both", uri, found, dropped)
			}
			if got := n.AllTaxonomyRefs(); !slices.Contains(got, node) || !slices.Contains(got, resourceUpdatedNode) {
				t.Errorf("notifications/resources/updated %s: record taxonomy %v; want %s and %s", uri, got, resourceUpdatedNode, node)
			}

			// resources/subscribe is decided by tool rules (tool_name_any:
			// ["resources/subscribe"]), not resource_rules, and its record
			// already carried the tool rule's node on main; this row pins it
			// so the resource surfaces stay alike. The URI is outside any
			// home, so the rule it names does not depend on where HOME is.
			const (
				subURI  = "file:///srv/app/.ssh/config"
				subRule = "mcp-safety-block-subscribe-credentials"
				subNode = "unauthorized-execution/agentic-attacks/mcp-resource-subscription-abuse"
			)
			s, forwarded := proxyURIVerdict(t, ev, MethodResourcesSubscribe, subURI)
			if s.Decision != string(policy.DecisionBlock) || forwarded || !slices.Contains(s.TriggeredRules, subRule) {
				t.Fatalf("resources/subscribe %s: %s %v (forwarded %v); want BLOCK naming %s", subURI, s.Decision, s.TriggeredRules, forwarded, subRule)
			}
			if got := s.AllTaxonomyRefs(); !slices.Contains(got, subNode) {
				t.Errorf("resources/subscribe %s: record taxonomy %v; want %s", subURI, got, subNode)
			}

			ev.SetMode("audit-only")
			a, forwarded := proxyURIVerdict(t, ev, MethodResourcesRead, uri)
			if a.Decision != string(policy.DecisionAudit) || !forwarded || !slices.Contains(a.TriggeredRules, rule) {
				t.Fatalf("audit-only resources/read %s: %s %v (forwarded %v); want AUDIT naming %s", uri, a.Decision, a.TriggeredRules, forwarded, rule)
			}
			if got := a.AllTaxonomyRefs(); !slices.Contains(got, node) {
				t.Errorf("audit-only resources/read %s: record taxonomy %v; want %s", uri, got, node)
			}
		})
	}
}
