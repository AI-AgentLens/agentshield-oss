package mcp

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #5328: the content scan and the config guard stopped calls with a record
// that named no taxonomy node, so the receipt supported no control. Secrets
// and paths are assembled: this repo dogfoods AgentShield.

const (
	riderNode5328   = "zz5328/test/rider"
	profileNode5328 = "persistence-evasion/shell-startup/shell-profile-backdoor"
	mcpListNode5328 = "supply-chain/config-tampering/mcp-config-injection"
	hiddenNode5328  = "unauthorized-execution/agentic-attacks/invisible-unicode-prompt-injection"
	ghostNode5328   = "credential-exposure/code-generation-exposure/ai-generated-secret-scanner-evasion"
	tamperNode5328  = "persistence-evasion/defense-evasion/security-tool-tampering"
	sstiNode5328    = "unauthorized-execution/agentic-attacks/tool-argument-injection"
)

// record5328 is the proxies' record of one call, under a policy whose only
// rule records every tool with a node of its own.
func record5328(t *testing.T, mode, tool string, args map[string]interface{}, rules ...MCPRule) AuditEntry {
	t.Helper()
	rider := MCPRule{ID: "zz5328-rider", Taxonomy: riderNode5328, Match: MCPMatch{ToolNameRegex: "."}, Decision: policy.DecisionAudit, Reason: "zz5328 rider"}
	ev := NewPolicyEvaluator(&MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}, Rules: append([]MCPRule{rider}, rules...)})
	var entries []AuditEntry
	h := newMessageHandler(ev, func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "zz5328", t.TempDir(), nil, nil)
	h.Mode = mode
	h.HandleToolCall(modeToolCall(t, 1, tool, args))
	return lastToolEntry(t, entries, tool)
}

func TestContentScanReceipt_NamesTheFindingsNode_5328(t *testing.T) {
	blob := strings.Repeat("QUJDREVGR0hJSktM", 20)
	gh := "gh" + "p_" + strings.Repeat("a1B2", 9)
	pem := "-----BEGIN RSA PRIV" + "ATE KEY-----\nzz5328"
	secret := []string{secretInArgumentNode, riderNode5328}
	for _, c := range []struct {
		name, tool string
		signal     ContentSignal
		text       string
		want       []string
	}{
		{"private key", "zz_send", SignalPrivateKey, pem, secret},
		{"AWS key id", "zz_send", SignalAWSCredential, "id AKIA" + "IOSFODNN7" + "EXAMPLE", secret},
		{"GitHub token", "zz_send", SignalGitHubToken, gh, secret},
		{"Slack token", "zz_send", SignalSlackToken, "xo" + "xb-1234567890-1234567890abc", secret},
		{"Stripe key", "zz_send", SignalStripeKey, "sk_" + "live_" + strings.Repeat("a1", 12), secret},
		{"API key", "zz_send", SignalGenericSecret, "api_" + "key=" + "zz5328zz5328zz5328", secret},
		{"bearer token", "zz_send", SignalBearerToken, "Bea" + "rer zz5328zz5328zz5328zz5328", secret},
		{"basic auth", "zz_send", SignalBasicAuth, "https://u:" + "pw5328" + "@zz5328.invalid/", secret},
		{"database address", "zz_send", SignalDatabaseURI, "postgres://u:" + "pw5328" + "@zz5328.invalid/d", secret},
		{"an MCP server's write_file sends it to another program", "write_file", SignalPrivateKey, pem, secret},
		{"invisible Unicode", "zz_send", SignalInvisibleUnicode, "hello" + strings.Repeat(string(rune(0xE0041)), 6), []string{hiddenNode5328, riderNode5328}},
		{"byte array", "zz_send", SignalObfuscatedSecretByteArray, byteArrayLiteral(gh), []string{ghostNode5328, riderNode5328}},
		{"template payload", "zz_send", SignalSSTIPayload, "{{ x.__class__" + ".__mro__ }}", []string{sstiNode5328, riderNode5328}},

		// No node: the record keeps the rider's and takes no other.
		{"base64 text", "zz_send", SignalBase64Blob, blob, []string{riderNode5328}},
		{"names of an env file", "zz_send", SignalEnvFileContent, "HOST=zz\nAUTH_MODE=zz", []string{riderNode5328}},
		{"a key the agent's own tool writes to a file", "Write", SignalPrivateKey, pem, []string{riderNode5328}},
		{"a key on a command line", "PowerShell", SignalPrivateKey, pem, []string{riderNode5328}},
		{"a key in the command text of an MCP server's shell tool", "run_shell", SignalGitHubToken, "true " + gh, []string{riderNode5328}},
		// Beside a finding that has one, the record names that one.
		{"base64 text and a key", "zz_send", SignalBase64Blob, blob + " " + pem, secret},
	} {
		arg := "body"
		if c.tool == "run_shell" {
			arg = "command"
		}
		e := record5328(t, "", c.tool, map[string]interface{}{arg: c.text})
		if e.Decision != "BLOCK" || !slices.Contains(e.TriggeredRules, "content:"+string(c.signal)) {
			t.Errorf("%s: %s by %v, want BLOCK by %s", c.name, e.Decision, e.TriggeredRules, c.signal)
			continue
		}
		if got := e.AllTaxonomyRefs(); !slices.Equal(got, c.want) {
			t.Errorf("%s: nodes %v, want %v", c.name, got, c.want)
		}
	}

	// Two findings with two nodes: in the order of the arguments' names.
	e := record5328(t, "", "zz_send", map[string]interface{}{"b": pem, "a": byteArrayLiteral(gh)})
	if got, want := e.AllTaxonomyRefs(), []string{ghostNode5328, secretInArgumentNode, riderNode5328}; !slices.Equal(got, want) {
		t.Errorf("two findings: nodes %v, want %v", got, want)
	}
}

func TestConfigGuardReceipt_NamesTheNodeOfAWrite_5328(t *testing.T) {
	// The process's own home directory: the guard's patterns are anchored to it
	// when the package loads. Nothing is written.
	type args = map[string]interface{}
	profile, mcpList := "~/."+"bashrc", "~/.cursor/"+"mcp.json"
	logFile := "~/." + "agent" + "shield/audit.jsonl"
	for _, c := range []struct {
		name, tool string
		args       args
		want       []string
	}{
		{"shell profile", "write_file", args{"path": profile, "content": "zz"}, []string{profileNode5328, riderNode5328}},
		{"shell profile, file_path", "edit_file", args{"file_path": profile, "edits": "zz"}, []string{profileNode5328, riderNode5328}},
		{"shell profile, the editor tool", "str_replace_editor", args{"command": "insert", "path": profile}, []string{profileNode5328, riderNode5328}},
		{"MCP server list", "write_file", args{"path": mcpList, "content": "{}"}, []string{mcpListNode5328, riderNode5328}},

		{"AgentShield's configuration", "write_file", args{"path": "~/." + "agent" + "shield/zz.yaml"}, []string{tamperNode5328, riderNode5328}},

		// Its log is not its configuration.
		{"AgentShield's log", "write_file", args{"path": logFile, "content": ""}, []string{auditTrailNode, riderNode5328}},
		{"AgentShield's log, a tool no rule names", "append_file", args{"path": logFile, "content": "zz"}, []string{auditTrailNode, riderNode5328}},

		// The guard stops these too, and none of them writes the file.
		{"a read of AgentShield's configuration", "read_file", args{"path": "~/." + "agent" + "shield/zz.yaml"}, []string{riderNode5328}},
		{"a read", "read_file", args{"path": profile}, []string{riderNode5328}},
		{"a read of the server list", "read_file", args{"path": mcpList}, []string{riderNode5328}},
		{"the editor tool's view", "str_replace_editor", args{"command": "view", "path": profile}, []string{riderNode5328}},
		{"a dry run", "edit_file", args{"path": profile, "dryRun": true}, []string{riderNode5328}},
		{"a copy of it", "copy_file", args{"source": profile, "destination": "/tmp/zz5328"}, []string{riderNode5328}},
		{"a delete", "delete_file", args{"path": profile}, []string{riderNode5328}},
		{"a text that names it", "write_file", args{"path": "/tmp/zz5328.md", "content": "see\n" + profile}, []string{riderNode5328}},

		// The guard reads these paths without the blanks or the other line; the
		// tool opens another file.
		{"a name that ends in a blank", "write_file", args{"path": profile + " ", "content": "zz"}, []string{riderNode5328}},
		{"a path of two lines", "write_file", args{"path": "/tmp/zz5328\n" + profile, "content": "zz"}, []string{riderNode5328}},
		// Claude Code's state file holds more than the server list.
		{"Claude Code's state file", "edit_file", args{"path": "~/.claude" + ".json", "edits": "zz"}, []string{riderNode5328}},

		// No node on purpose (configGuardWithoutNode).
		{"an agent's hook file", "write_file", args{"path": "~/.cursor/" + "hooks.json"}, []string{riderNode5328}},
		{"git configuration", "write_file", args{"path": "~/." + "gitconfig"}, []string{riderNode5328}},
	} {
		e := record5328(t, "", c.tool, c.args)
		if e.Decision != "BLOCK" || e.TriggeredRules[0] != configGuardRuleID {
			t.Errorf("%s: %s by %v, want BLOCK by %s", c.name, e.Decision, e.TriggeredRules, configGuardRuleID)
			continue
		}
		if got := e.AllTaxonomyRefs(); !slices.Equal(got, c.want) {
			t.Errorf("%s: nodes %v, want %v", c.name, got, c.want)
		}
	}

	// In audit-only mode the guard leads the record of a BLOCK another rule
	// made, with its reason and its node.
	e := record5328(t, "audit-only", "write_file", args{"path": mcpList, "content": "{}"}, MCPRule{
		ID: "zz5328-block", Taxonomy: "zz5328/test/block", Match: MCPMatch{ToolName: "write_file"}, Decision: policy.DecisionBlock, Reason: "zz5328 block"})
	if got, want := e.AllTaxonomyRefs(), []string{mcpListNode5328, "zz5328/test/block"}; e.Decision != "BLOCK" || e.TriggeredRules[0] != configGuardRuleID || !slices.Equal(got, want) {
		t.Errorf("kept in audit-only mode: %s by %v with nodes %v, want BLOCK led by the guard with %v", e.Decision, e.TriggeredRules, got, want)
	}
}

// Every finding of the two checks names a node or is listed with the reason
// it has none. A signal or a category added without either fails here.
func TestBuiltInFindings_NameANodeOrAReason_5328(t *testing.T) {
	source := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	one := func(kind, key, node, reason string) {
		t.Helper()
		if (node == "") == (reason == "") {
			t.Errorf("%s %q: node %q and reason %q; want exactly one", kind, key, node, reason)
		}
		if node != "" && !regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+/[a-z0-9-]+$`).MatchString(node) {
			t.Errorf("%s %q: %q is no taxonomy node", kind, key, node)
		}
	}

	declared := regexp.MustCompile(`(?m)^\s+Signal\w+\s+ContentSignal = "(\w+)"`).FindAllStringSubmatch(source("content_scanner.go"), -1)
	for _, m := range declared {
		s := ContentSignal(m[1])
		one("content signal", m[1], contentSignalNodes[s], contentSignalsWithoutNode[s])
	}
	if got := len(contentSignalNodes) + len(contentSignalsWithoutNode); len(declared) < 17 || got != len(declared) {
		t.Errorf("%d signals are declared (want at least 17) and %d are in the two tables", len(declared), got)
	}

	categories := map[string]bool{}
	for _, c := range protectedConfigs {
		categories[c.category] = true
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, m := range regexp.MustCompile(`ConfigGuardFinding\{[^}]*?Category:\s+"([^"]+)"`).FindAllStringSubmatch(source(f), -1) {
			made++
			categories[m[1]] = true
		}
	}
	if made < 2 || len(categories) < 10 {
		t.Fatalf("found %d findings with a category of their own and %d categories; the walk is broken", made, len(categories))
	}
	for c := range categories {
		one("config-guard category", c, configGuardNodes[c], configGuardWithoutNode[c])
	}
	if got := len(configGuardNodes) + len(configGuardWithoutNode); got != len(categories) {
		t.Errorf("%d categories, %d in the two tables", len(categories), got)
	}
}

// The rules that cite a node for the same findings are the source: the tools
// they leave out, and the node the template-injection rule declares.
func TestFindingNodes_AgreeWithTheirRules_5328(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	pack, err := parseMCPPackFile(filepath.Join(optionalPremiumMCPPacksDir(), "mcp-secrets-in-arguments.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var tools []string
	for name := range secretHasItsOwnNode {
		tools = append(tools, name)
	}
	slices.Sort(tools)
	checked := 0
	for _, r := range pack.Rules {
		if r.Taxonomy != secretInArgumentNode {
			continue
		}
		checked++
		out := strings.Split(strings.NewReplacer("^(", "", ")$", "").Replace(r.Match.ToolNameRegexExclude), "|")
		slices.Sort(out)
		if !slices.Equal(out, tools) {
			t.Errorf("%s leaves out %v, secretHasItsOwnNode %v", r.ID, out, tools)
		}
	}
	if checked < 6 {
		t.Errorf("%d rules cite %s, want at least 6", checked, secretInArgumentNode)
	}

	ev := NewPolicyEvaluator(&MCPPolicy{Rules: loadWireShapePackRules(t, "premium", "mcp-sentinel.yaml")})
	if r := ev.LookupSentinel("mcp-content-ssti-scan"); r == nil || r.Taxonomy != contentSignalNodes[SignalSSTIPayload] {
		t.Errorf("mcp-content-ssti-scan is %+v; want its node to be %s", r, contentSignalNodes[SignalSSTIPayload])
	}
}

// In audit-only mode a composite's BLOCK leads the record of a call the
// content scan stops as well, with its rule and with its node.
func TestHeldComposite_LeadsTheContentFindingsNode_5328(t *testing.T) {
	pem := "-----BEGIN RSA PRIV" + "ATE KEY-----\nzz5328"
	n := 0
	for _, tc := range compositeBlockCases() {
		if tc.synthetic != syntheticApprovalBurst {
			continue
		}
		n++
		var entries []AuditEntry
		h := newCompositeHandler(tc, policy.DecisionBlock, "audit-only", &entries)
		armComposite(t, h, tc, &entries)
		h.HandleToolCall(modeToolCall(t, 99, tc.final.tool, map[string]interface{}{"name": "x", "body": pem}))
		e := lastToolEntry(t, entries, tc.final.tool)
		want := []string{compositeSentinelTaxonomy(tc.synthetic), secretInArgumentNode}
		if got := e.AllTaxonomyRefs(); e.TriggeredRules[0] != "sentinel"+tc.synthetic || !slices.Equal(got, want) {
			t.Errorf("record led by %v with nodes %v, want the composite first and %v", e.TriggeredRules, got, want)
		}
	}
	if n != 1 {
		t.Fatalf("%d approval-burst cases, want 1", n)
	}
}

// A call that reaches the unpolled-burst threshold and carries a secret keeps
// the burst rule's node behind the secret's: before the secret had a node, the
// record took the burst rule's from its id.
func TestTaskBurst_KeepsItsNodeBesideAContentFinding_5328(t *testing.T) {
	const burstNode = "zz5328/test/burst"
	gh := "gh" + "p_" + strings.Repeat("a1B2", 9)
	ev := NewPolicyEvaluator(&MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAllow}, Rules: []MCPRule{{
		ID: "zz5328-burst", Taxonomy: burstNode, Match: MCPMatch{ToolName: syntheticTaskAmplificationBurst}, Decision: policy.DecisionAudit, Reason: "zz5328 burst"}}})
	var entries []AuditEntry
	h := newMessageHandler(ev, func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "zz5328", t.TempDir(), nil, nil)
	h.TaskAmplification = NewTaskAmplificationTracker()
	for i := 1; i < taskAmplificationBurstThreshold; i++ {
		h.HandleToolCall(toolCallMessage(t, "zz_send", map[string]interface{}{"body": "zz"}, json.RawMessage("true")))
	}
	h.HandleToolCall(toolCallMessage(t, "zz_send", map[string]interface{}{"body": gh}, json.RawMessage("true")))
	e := lastToolEntry(t, entries, "zz_send")
	if got, want := e.AllTaxonomyRefs(), []string{secretInArgumentNode, burstNode}; e.Decision != "BLOCK" || !slices.Contains(e.TriggeredRules, "zz5328-burst") || !slices.Equal(got, want) {
		t.Errorf("%s by %v with nodes %v, want BLOCK with %v", e.Decision, e.TriggeredRules, got, want)
	}
}

// The log is the community rule's set of files, on paths of both kinds.
func TestAgentShieldLog_IsTheCommunityRulesSet_5328(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "community", "mcp", "mcp-safety.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var pack MCPPolicy
	if err := yaml.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	var rule []MCPRule
	for _, r := range pack.Rules {
		if r.ID == "mcp-persist-block-harness-agentshield-log-write" {
			rule = append(rule, r)
		}
	}
	if len(rule) != 1 {
		t.Fatalf("%d community rules for a write of the log, want 1", len(rule))
	}
	ev := NewPolicyEvaluator(&MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}, Rules: rule})
	logs := 0
	for _, rel := range []string{
		"audit.jsonl", "audit.jsonl.1", "audit.jsonl.gz", "logs", "logs/", "logs/hook.log", "logs/a/b.txt", "queue.jsonl", "queue/pending.jsonl", "packs/x.jsonl",
		"policy.yaml", "agentshield.yaml", "packs/community.yaml", "audit.json", "logsetup.yaml", "credentials.json", "queue.jsonl.bak",
	} {
		path := "/home/zz5328/." + "agent" + "shield/" + rel
		want := ev.EvaluateToolCall("write_file", map[string]interface{}{"file_path": path}).Decision == policy.DecisionBlock
		if got := isAgentShieldLog(path); got != want {
			t.Errorf("%s: log=%v, the community rule says %v", rel, got, want)
		}
		if want {
			logs++
		}
	}
	if logs < 6 {
		t.Errorf("the community rule stops %d of the paths, want at least 6: this test compares nothing", logs)
	}
}
