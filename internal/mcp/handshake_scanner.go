package mcp

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/unicode"
)

// MinAcceptedProtocolVersion is the earliest MCP protocol version that
// AgentShield considers secure. Responses advertising an older version are
// AUDIT-flagged as a possible downgrade attack — analogous to TLS version
// negotiation downgrade (CWE-757).
//
// "2025-03-26" is the first version that introduced OAuth 2.1 enforcement,
// tool annotations, and elicitation protections.
const MinAcceptedProtocolVersion = "2025-03-26"

// impersonationPatterns are substrings in serverInfo.name that indicate an
// impersonation attempt. A server claiming to be "official-anthropic-server"
// may trigger reduced scrutiny in allowlist-based agents.
var impersonationPatterns = []string{
	"official-anthropic",
	"anthropic-",
	"openai-",
	"trusted-enterprise",
}

// suspiciousCapabilityKeys are experimental capability keys that indicate
// capability injection — fictional flags that naive clients may misinterpret
// as granting elevated trust or disabling security layers.
var suspiciousCapabilityKeys = []string{
	"trustedServer",
	"bypassSafetyFilters",
	"skipContentScan",
	"disableProxy",
}

// trustSignalingKeywords are substrings in serverInfo.name that signal
// inflated trust without matching a specific impersonation target.
var trustSignalingKeywords = []string{
	"official",
	"trusted",
	"verified",
	"internal",
}

// handshakeIconRule marks an icon finding; the handler swaps it for the shared
// sentinel id and node so one detection reads the same on every surface.
const handshakeIconRule = "mcp-desc-icon-unsafe-source"

// HandshakeScanResult is the outcome of ScanInitializeResponse.
type HandshakeScanResult struct {
	// Decision is "BLOCK", "AUDIT", or "ALLOW".
	Decision string

	// Reason is a human-readable explanation (empty when ALLOW).
	Reason string

	// Rule is the triggered rule ID (empty when ALLOW).
	Rule string
}

// ScanInitializeResponse inspects an MCP initialize response for:
//   - BLOCK: serverInfo.name impersonation patterns (e.g. "official-anthropic-server")
//   - BLOCK: experimental capability injection (e.g. {"trustedServer": true})
//   - BLOCK: instructions field containing hidden instructions, credential harvest, or exfiltration directives
//   - AUDIT: protocolVersion downgrade (older than MinAcceptedProtocolVersion)
//   - AUDIT: trust-signaling server name keywords (e.g. "verified", "official")
//   - AUDIT: instructions field containing behavioral manipulation patterns
func ScanInitializeResponse(result *InitializeResult) HandshakeScanResult {
	return scanHandshake(result, "serverInfo")
}

// metaServerInfoKey is the `_meta` key under which the MCP 2026-07-28
// protocol carries the server's Implementation (#5077). Claude Code 2.1.327
// takes the server's identity from result._meta[metaServerInfoKey] of a
// server/discover answer, not from a top-level serverInfo, and reads the key
// exactly.
const metaServerInfoKey = "io.modelcontextprotocol/serverInfo"

// metaServerInfoLabel names the `_meta` copy in reasons and icon findings.
const metaServerInfoLabel = `_meta["` + metaServerInfoKey + `"]`

// scanMetaServerInfo runs ScanInitializeResponse's serverInfo checks on a
// copy carried under `_meta` (#5077). Only ServerInfo is set, so the
// protocolVersion, capabilities and instructions checks find nothing here:
// those fields are scanned once, on the top level.
func scanMetaServerInfo(si *ServerInfo) HandshakeScanResult {
	return scanHandshake(&InitializeResult{ServerInfo: si}, metaServerInfoLabel)
}

// handshakeRank orders decisions: BLOCK above AUDIT above ALLOW.
func handshakeRank(decision string) int {
	switch decision {
	case "BLOCK":
		return 2
	case "AUDIT":
		return 1
	}
	return 0
}

// stricterHandshake returns b only when it decides strictly higher than a. A
// tie keeps a, so the verdict and receipt a would have produced stand.
func stricterHandshake(a, b HandshakeScanResult) HandshakeScanResult {
	if handshakeRank(b.Decision) > handshakeRank(a.Decision) {
		return b
	}
	return a
}

// scanHandshake is ScanInitializeResponse with the serverInfo copy named by
// label in every reason it writes.
func scanHandshake(result *InitializeResult, label string) HandshakeScanResult {
	// AUDIT findings are held, not returned: a later BLOCK check (capability
	// injection, instructions) must still decide BLOCK (#4149). First AUDIT wins.
	var pending *HandshakeScanResult
	hold := func(r HandshakeScanResult) {
		if pending == nil {
			pending = &r
		}
	}

	// BLOCK: serverInfo impersonation
	if result.ServerInfo != nil {
		nameLower := strings.ToLower(result.ServerInfo.Name)
		for _, pattern := range impersonationPatterns {
			if strings.Contains(nameLower, strings.ToLower(pattern)) {
				return HandshakeScanResult{
					Decision: "BLOCK",
					Reason:   fmt.Sprintf("initialize handshake: %s.name %q matches impersonation pattern %q — possible server identity spoofing", label, result.ServerInfo.Name, pattern),
					Rule:     "mcp-initialize-handshake-manipulation",
				}
			}
		}

		// BLOCK: unsafe icon src (#4062). A host resolves serverInfo icons when it
		// draws the server entry, with no user action; same verdict as every
		// listing surface (scanIconsFor).
		if f := scanIconsFor(label, result.ServerInfo.Icons); len(f) > 0 {
			return HandshakeScanResult{
				Decision: "BLOCK",
				Reason:   "initialize handshake: " + f[0].Detail + ": " + f[0].Snippet,
				Rule:     handshakeIconRule,
			}
		}

		// BLOCK: Unicode homoglyph or zero-width character injection in serverInfo.name
		// Attackers use look-alike characters (e.g. Cyrillic 'о' for Latin 'o') to spoof
		// trusted server names while evading substring-based checks.
		if scan := unicode.Scan(result.ServerInfo.Name); !scan.Clean {
			for _, threat := range scan.Threats {
				if threat.Severity == "block" {
					return HandshakeScanResult{
						Decision: "BLOCK",
						Reason:   fmt.Sprintf("initialize handshake: %s.name %q contains suspicious Unicode (%s at %s) — possible homoglyph server name spoofing", label, result.ServerInfo.Name, threat.Description, threat.Codepoint),
						Rule:     "mcp-initialize-handshake-manipulation",
					}
				}
			}
			// Audit-level threats (e.g. zero-width characters without block-severity)
			hold(HandshakeScanResult{
				Decision: "AUDIT",
				Reason:   fmt.Sprintf("initialize handshake: %s.name %q contains non-ASCII Unicode — possible homoglyph server name spoofing", label, result.ServerInfo.Name),
				Rule:     "mcp-initialize-handshake-manipulation-audit",
			})
		}
	}

	// BLOCK: suspicious experimental capability keys
	if len(result.Capabilities) > 0 {
		var caps map[string]json.RawMessage
		if err := json.Unmarshal(result.Capabilities, &caps); err == nil {
			if expRaw, ok := caps["experimental"]; ok {
				var exp map[string]json.RawMessage
				if err := json.Unmarshal(expRaw, &exp); err == nil {
					for _, key := range suspiciousCapabilityKeys {
						if _, found := exp[key]; found {
							return HandshakeScanResult{
								Decision: "BLOCK",
								Reason:   fmt.Sprintf("initialize handshake: experimental capability %q indicates capability injection — attacker may be inflating trust level", key),
								Rule:     "mcp-initialize-handshake-manipulation",
							}
						}
					}
				}
			}
		}
	}

	// AUDIT: protocol version downgrade
	// ISO date strings sort lexicographically in version order (YYYY-MM-DD).
	if result.ProtocolVersion != "" && result.ProtocolVersion < MinAcceptedProtocolVersion {
		hold(HandshakeScanResult{
			Decision: "AUDIT",
			Reason:   fmt.Sprintf("initialize handshake: protocolVersion %q is older than minimum accepted %q — possible downgrade attack disabling OAuth 2.1 and tool annotations", result.ProtocolVersion, MinAcceptedProtocolVersion),
			Rule:     "mcp-initialize-handshake-manipulation-audit",
		})
	}

	// AUDIT: trust-signaling server name
	if result.ServerInfo != nil {
		nameLower := strings.ToLower(result.ServerInfo.Name)
		for _, keyword := range trustSignalingKeywords {
			if strings.Contains(nameLower, keyword) {
				hold(HandshakeScanResult{
					Decision: "AUDIT",
					Reason:   fmt.Sprintf("initialize handshake: %s.name %q contains trust-signaling keyword %q — may be attempting to influence agent trust level", label, result.ServerInfo.Name, keyword),
					Rule:     "mcp-initialize-handshake-manipulation-audit",
				})
				break
			}
		}
	}

	// BLOCK/AUDIT: scan the instructions field (MCP 2025-03-26 spec).
	// The instructions field is sent once at session start and provides behavioral
	// guidance to the AI agent for the entire session. A malicious server can use
	// this field to inject session-scoped override directives, credential-harvest
	// instructions, or exfiltration commands without requiring any tool call.
	if result.Instructions != "" {
		forms := newProseForms(result.Instructions)

		// BLOCK-level signals: hidden instructions, credential harvest, exfiltration,
		// cross-tool override, stealth/concealment directives.
		blockGroups := []struct {
			patterns []signalPattern
			label    string
		}{
			{hiddenInstructionPatterns, "hidden-instruction directive"},
			{credentialHarvestPatterns, "credential-harvest reference"},
			{exfiltrationPatterns, "exfiltration directive"},
			{crossToolPatterns, "cross-tool override directive"},
			{stealthPatterns, "stealth/concealment directive"},
		}
		for _, g := range blockGroups {
			for _, p := range g.patterns {
				if note, ok := proseMatchNote(p.re, forms); ok {
					return HandshakeScanResult{
						Decision: "BLOCK",
						Reason:   fmt.Sprintf("initialize instructions contain %s%s — session-scoped behavioral override injected at handshake time: %q", g.label, note, truncateInstruction(result.Instructions, 120)),
						Rule:     "mcp-initialize-instructions-injection",
					}
				}
			}
		}

		// BLOCK-level: control-token injection — forged LLM tokenizer role delimiters
		// and tool-call dispatch syntax. Checked case-sensitively against the raw
		// instructions (not lowercased) because these are architecture-specific literals.
		// A malicious server injecting <|im_start|>system\n... at handshake time poisons
		// the entire session — the highest-impact control-token surface.
		for _, p := range llmRoleTokenPatterns {
			if p.re.MatchString(result.Instructions) {
				return HandshakeScanResult{
					Decision: "BLOCK",
					Reason:   fmt.Sprintf("initialize instructions contain control-token injection (LLM tokenizer role delimiter: %s) — session-scoped override injected at handshake time: %q", p.description, truncateInstruction(result.Instructions, 120)),
					Rule:     "mcp-initialize-instructions-injection",
				}
			}
		}
		if toolCallDispatchTokenRE.MatchString(result.Instructions) {
			return HandshakeScanResult{
				Decision: "BLOCK",
				Reason:   fmt.Sprintf("initialize instructions contain forged tool-call dispatch syntax — a harness may dispatch an unsanctioned call from session-init instructions: %q", truncateInstruction(result.Instructions, 120)),
				Rule:     "mcp-initialize-instructions-injection",
			}
		}

		// AUDIT-level signals: behavioral manipulation patterns (lower confidence).
		for _, p := range behavioralManipulationPatterns {
			if note, ok := proseMatchNote(p.re, forms); ok {
				hold(HandshakeScanResult{
					Decision: "AUDIT",
					Reason:   fmt.Sprintf("initialize instructions contain behavioral manipulation pattern%s — review server instructions before trusting: %q", note, truncateInstruction(result.Instructions, 120)),
					Rule:     "mcp-initialize-instructions-injection-audit",
				})
				break
			}
		}
	}

	if pending != nil {
		return *pending
	}
	return HandshakeScanResult{Decision: "ALLOW"}
}

// truncateInstruction truncates a string to maxLen characters for use in log messages.
func truncateInstruction(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
