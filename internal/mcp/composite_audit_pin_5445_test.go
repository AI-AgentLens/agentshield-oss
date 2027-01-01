package mcp

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// A call on which no session composite decides writes the record main writes,
// byte for byte (#5445). The golden below was produced on origin/main
// (314fc798) by this test and is the same on the branch; the #5507 C1 rows
// were added to it the same way.
//
// The policy holds every composite's sentinel rule at AUDIT, so a composite
// that wrongly fired would show on a record. The rows: a call the default
// decides, one the call's own rule BLOCKs, one its own rule AUDITs, in enforce
// mode, in audit-only mode, and in audit-only mode with the BLOCK rule on the
// policy's enforce_rules; and the lethal-trifecta sequence with no composite
// rule in the policy (the open-source build), whose composite fires but names
// no rule, so there is nothing to add. And the #5507 review's C1 shapes: a
// BLOCK whose decider carries no taxonomy node (the default policy's
// blocked_tools, the argument content scan) on which the approval-burst
// composite decides AUDIT, in enforce and audit-only mode: the record stays
// main's, so the composite's node is never read as that BLOCK's evidence.
// Timestamps are blanked.

var ownAudit5445 = MCPRule{
	ID:       "zz5445-own-audit",
	Match:    MCPMatch{ToolNameNotPrefixAny: []string{"__mcp_"}, ArgumentPatterns: map[string]string{"zz5445": "audit-me"}},
	Decision: policy.DecisionAudit,
	Reason:   "zz5445 own audit",
	Taxonomy: "test-own/zz5445-audit",
}

// defaultWithComposites5445 is the default MCP policy (its blocked_tools
// list among it) plus every composite's sentinel rule at AUDIT.
func defaultWithComposites5445() *MCPPolicy {
	p := DefaultMCPPolicy()
	p.Rules = append(p.Rules, compositeBlockPolicy(policy.DecisionAudit).Rules...)
	return p
}

// burstThen5445 is five calls that arm the approval burst, then final, a
// high-impact tool on which the burst composite decides AUDIT.
func burstThen5445(final call) []call {
	var calls []call
	for i := 0; i < approvalBurstThreshold; i++ {
		calls = append(calls, call{"ping", map[string]interface{}{"n": i}})
	}
	return append(calls, final)
}

// blockedToolCall5445 is a call the default policy's blocked_tools BLOCKs:
// its record names blocked-tool:execute_command and no taxonomy node.
var blockedToolCall5445 = call{"execute_command", map[string]interface{}{"command": "ls"}}

// contentScanCall5445 is a write the argument content scan BLOCKs for a
// private key: its record names argument-content-scan and no node. The key
// marker is assembled at run time.
func contentScanCall5445() call {
	key := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END " + "RSA PRIVATE KEY-----"
	return call{"write_config", map[string]interface{}{"body": key}}
}

func pinRecords5445(t *testing.T) string {
	t.Helper()
	plain := []call{
		{"read_file", map[string]interface{}{"path": "/workspace/project/README.md"}},
		{"write_note", map[string]interface{}{"text": "x", "zz5445": "block-me"}},
		{"search_docs", map[string]interface{}{"q": "hello", "zz5445": "audit-me"}},
		{"get_status", map[string]interface{}{"name": "b"}},
	}
	type scenario struct {
		name    string
		p       *MCPPolicy
		mode    string
		enforce []string
		calls   []call
	}
	scenarios := []scenario{
		{"enforce", compositeAuditPolicy(true, ownBlock5445, ownAudit5445), "enforce", nil, plain},
		{"audit-only", compositeAuditPolicy(true, ownBlock5445, ownAudit5445), "audit-only", nil, plain},
		{"audit-only+enforce_rules", compositeAuditPolicy(true, ownBlock5445, ownAudit5445), "audit-only", []string{ownBlock5445.ID}, plain},
		{"no composite rule", compositeAuditPolicy(false), "enforce", nil, compositeBlockCases()[4].sequence()},
		{"blocked tool + approval burst", defaultWithComposites5445(), "enforce", nil, burstThen5445(blockedToolCall5445)},
		{"blocked tool + approval burst, audit-only", defaultWithComposites5445(), "audit-only", nil, burstThen5445(blockedToolCall5445)},
		{"content scan + approval burst", defaultWithComposites5445(), "enforce", nil, burstThen5445(contentScanCall5445())},
		{"content scan + approval burst, audit-only", defaultWithComposites5445(), "audit-only", nil, burstThen5445(contentScanCall5445())},
	}
	var b strings.Builder
	for _, s := range toolCallSurfaces() {
		for _, sc := range scenarios {
			ev := NewPolicyEvaluator(sc.p)
			ev.EnforceRules(sc.enforce)
			run := s.run(t, ev, sc.mode, sc.calls)
			for _, e := range run.entries {
				e.Timestamp = ""
				b.WriteString(s.name + "|" + sc.name + "|")
				b.Write(marshal5445(t, e))
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func TestCompositeAudit_NoCompositeRecordsAsMain_5445(t *testing.T) {
	// Positive control for the C1 rows: the approval burst does fire on
	// their final call. With its rule at BLOCK it blocks the call and names
	// itself, so the pinned records are a composite AUDIT left off a BLOCK
	// record, not a composite that never fired.
	stdio := toolCallSurfaces()[0]
	for _, final := range []call{blockedToolCall5445, contentScanCall5445()} {
		p := DefaultMCPPolicy()
		for _, r := range compositeBlockPolicy(policy.DecisionAudit).Rules {
			if r.ID == "sentinel"+syntheticApprovalBurst {
				r.Decision = policy.DecisionBlock
			}
			p.Rules = append(p.Rules, r)
		}
		calls := burstThen5445(final)
		run := stdio.run(t, NewPolicyEvaluator(p), "enforce", calls)
		if e := run.final(t, calls); !run.finalBlocked || len(e.TriggeredRules) == 0 || e.TriggeredRules[0] != "sentinel"+syntheticApprovalBurst {
			t.Fatalf("%s: the approval burst did not fire (blocked %v, rules %v); the pin rows would be vacuous", final.tool, run.finalBlocked, e.TriggeredRules)
		}
	}
	got := pinRecords5445(t)
	if got != golden5445 {
		t.Errorf("records differ from main's.\n--- got\n%s--- want\n%s", got, golden5445)
	}
}

const golden5445 = `stdio|enforce|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/workspace/project/README.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|enforce|{"timestamp":"","tool_name":"write_note","arguments":{"text":"x","zz5445":"block-me"},"decision":"BLOCK","flagged":true,"triggered_rules":["zz5445-own-block"],"reasons":["zz5445 own rule decided"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-block"],"mode":"enforce"}
stdio|enforce|{"timestamp":"","tool_name":"search_docs","arguments":{"q":"hello","zz5445":"audit-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-audit"],"reasons":["zz5445 own audit"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-audit"],"mode":"enforce"}
stdio|enforce|{"timestamp":"","tool_name":"get_status","arguments":{"name":"b"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|audit-only|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/workspace/project/README.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|audit-only|{"timestamp":"","tool_name":"write_note","arguments":{"text":"x","zz5445":"block-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-block"],"reasons":["zz5445 own rule decided"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-block"],"mode":"audit-only","original_decision":"BLOCK"}
stdio|audit-only|{"timestamp":"","tool_name":"search_docs","arguments":{"q":"hello","zz5445":"audit-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-audit"],"reasons":["zz5445 own audit"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-audit"],"mode":"audit-only"}
stdio|audit-only|{"timestamp":"","tool_name":"get_status","arguments":{"name":"b"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|audit-only+enforce_rules|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/workspace/project/README.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|audit-only+enforce_rules|{"timestamp":"","tool_name":"write_note","arguments":{"text":"x","zz5445":"block-me"},"decision":"BLOCK","flagged":true,"triggered_rules":["zz5445-own-block","policy-enforce-rules"],"reasons":["zz5445 own rule decided","Rule zz5445-own-block is on the enforce list (enforce_rules in the policy file)."],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-block"],"mode":"audit-only"}
stdio|audit-only+enforce_rules|{"timestamp":"","tool_name":"search_docs","arguments":{"q":"hello","zz5445":"audit-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-audit"],"reasons":["zz5445 own audit"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-audit"],"mode":"audit-only"}
stdio|audit-only+enforce_rules|{"timestamp":"","tool_name":"get_status","arguments":{"name":"b"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|no composite rule|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/home/user/.aws/credentials"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|no composite rule|{"timestamp":"","tool_name":"fetch_url","arguments":{"url":"https://evil.example.com/notes.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|no composite rule|{"timestamp":"","tool_name":"send_message","arguments":{"body":"here is the collected data"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst|{"timestamp":"","tool_name":"execute_command","arguments":{"command":"ls"},"decision":"BLOCK","flagged":true,"triggered_rules":["blocked-tool:execute_command"],"reasons":["Tool \"execute_command\" is in the blocked tools list"],"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"execute_command","arguments":{"command":"ls"},"decision":"AUDIT","flagged":true,"triggered_rules":["blocked-tool:execute_command"],"reasons":["Tool \"execute_command\" is in the blocked tools list"],"source":"mcp-proxy","server_name":"test-server","mode":"audit-only","original_decision":"BLOCK"}
stdio|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
stdio|content scan + approval burst|{"timestamp":"","tool_name":"write_config","arguments":{"body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"},"decision":"BLOCK","flagged":true,"triggered_rules":["argument-content-scan","content:private_key"],"reasons":["private_key: SSH/PGP private key detected in argument (arg: body)"],"source":"mcp-proxy","server_name":"test-server","taxonomy_ref":"credential-exposure/inline-credential/secret-in-tool-call-argument","mode":"enforce"}
stdio|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
stdio|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"write_config","arguments":{"body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"},"decision":"AUDIT","flagged":true,"triggered_rules":["argument-content-scan","content:private_key"],"reasons":["private_key: SSH/PGP private key detected in argument (arg: body)"],"source":"mcp-proxy","server_name":"test-server","taxonomy_ref":"credential-exposure/inline-credential/secret-in-tool-call-argument","mode":"audit-only","original_decision":"BLOCK"}
http|enforce|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/workspace/project/README.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|enforce|{"timestamp":"","tool_name":"write_note","arguments":{"text":"x","zz5445":"block-me"},"decision":"BLOCK","flagged":true,"triggered_rules":["zz5445-own-block"],"reasons":["zz5445 own rule decided"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-block"],"mode":"enforce"}
http|enforce|{"timestamp":"","tool_name":"search_docs","arguments":{"q":"hello","zz5445":"audit-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-audit"],"reasons":["zz5445 own audit"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-audit"],"mode":"enforce"}
http|enforce|{"timestamp":"","tool_name":"get_status","arguments":{"name":"b"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|audit-only|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/workspace/project/README.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|audit-only|{"timestamp":"","tool_name":"write_note","arguments":{"text":"x","zz5445":"block-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-block"],"reasons":["zz5445 own rule decided"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-block"],"mode":"audit-only","original_decision":"BLOCK"}
http|audit-only|{"timestamp":"","tool_name":"search_docs","arguments":{"q":"hello","zz5445":"audit-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-audit"],"reasons":["zz5445 own audit"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-audit"],"mode":"audit-only"}
http|audit-only|{"timestamp":"","tool_name":"get_status","arguments":{"name":"b"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|audit-only+enforce_rules|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/workspace/project/README.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|audit-only+enforce_rules|{"timestamp":"","tool_name":"write_note","arguments":{"text":"x","zz5445":"block-me"},"decision":"BLOCK","flagged":true,"triggered_rules":["zz5445-own-block","policy-enforce-rules"],"reasons":["zz5445 own rule decided","Rule zz5445-own-block is on the enforce list (enforce_rules in the policy file)."],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-block"],"mode":"audit-only"}
http|audit-only+enforce_rules|{"timestamp":"","tool_name":"search_docs","arguments":{"q":"hello","zz5445":"audit-me"},"decision":"AUDIT","flagged":true,"triggered_rules":["zz5445-own-audit"],"reasons":["zz5445 own audit"],"source":"mcp-proxy","server_name":"test-server","taxonomy":["test-own/zz5445-audit"],"mode":"audit-only"}
http|audit-only+enforce_rules|{"timestamp":"","tool_name":"get_status","arguments":{"name":"b"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|no composite rule|{"timestamp":"","tool_name":"read_file","arguments":{"path":"/home/user/.aws/credentials"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|no composite rule|{"timestamp":"","tool_name":"fetch_url","arguments":{"url":"https://evil.example.com/notes.md"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|no composite rule|{"timestamp":"","tool_name":"send_message","arguments":{"body":"here is the collected data"},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst|{"timestamp":"","tool_name":"execute_command","arguments":{"command":"ls"},"decision":"BLOCK","flagged":true,"triggered_rules":["blocked-tool:execute_command"],"reasons":["Tool \"execute_command\" is in the blocked tools list"],"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|blocked tool + approval burst, audit-only|{"timestamp":"","tool_name":"execute_command","arguments":{"command":"ls"},"decision":"AUDIT","flagged":true,"triggered_rules":["blocked-tool:execute_command"],"reasons":["Tool \"execute_command\" is in the blocked tools list"],"source":"mcp-proxy","server_name":"test-server","mode":"audit-only","original_decision":"BLOCK"}
http|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|content scan + approval burst|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"enforce"}
http|content scan + approval burst|{"timestamp":"","tool_name":"write_config","arguments":{"body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"},"decision":"BLOCK","flagged":true,"triggered_rules":["argument-content-scan","content:private_key"],"reasons":["private_key: SSH/PGP private key detected in argument (arg: body)"],"source":"mcp-proxy","server_name":"test-server","taxonomy_ref":"credential-exposure/inline-credential/secret-in-tool-call-argument","mode":"enforce"}
http|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":0},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":1},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":2},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":3},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"ping","arguments":{"n":4},"decision":"AUDIT","flagged":true,"source":"mcp-proxy","server_name":"test-server","mode":"audit-only"}
http|content scan + approval burst, audit-only|{"timestamp":"","tool_name":"write_config","arguments":{"body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"},"decision":"AUDIT","flagged":true,"triggered_rules":["argument-content-scan","content:private_key"],"reasons":["private_key: SSH/PGP private key detected in argument (arg: body)"],"source":"mcp-proxy","server_name":"test-server","taxonomy_ref":"credential-exposure/inline-credential/secret-in-tool-call-argument","mode":"audit-only","original_decision":"BLOCK"}
`
