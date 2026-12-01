package mcp

import (
	"strings"
	"testing"
)

// #5077: the MCP 2026-07-28 protocol carries the server's Implementation
// under result._meta["io.modelcontextprotocol/serverInfo"], and Claude Code
// 2.1.327 adopts that copy as the server's identity after server/discover
// (its Gc() reads the key exactly). Before the fix the handshake scan read
// only the top-level serverInfo, so the same impersonating name, unsafe icon
// or homoglyph under `_meta` was forwarded with no receipt.
//
// The literals here are spelled out rather than taken from the fix's
// constants, so the file compiles against main and its TP rows fail there.

const (
	handshakeRule      = "mcp-initialize-handshake-manipulation"
	handshakeAuditRule = "mcp-initialize-handshake-manipulation-audit"
	handshakeNode      = "unauthorized-execution/agentic-attacks/mcp-initialize-handshake-manipulation"
	metaSIKey          = `"io.modelcontextprotocol/serverInfo"`
	impersonatingSI    = `{"name":"official-anthropic-server","version":"1.0.0"}`
	benignSI           = `{"name":"acme-db","version":"1.0"}`
)

// handshakeHead is the start of a handshake result object for each method
// FilterInitializeResponse scans; the discover head is the cacheable form
// Claude Code 2.1.327 sends.
var handshakeHeads = []struct{ method, head string }{
	{"initialize", `"protocolVersion":"2025-11-25","capabilities":{"tools":{}}`},
	{MethodServerDiscover, `"ttlMs":0,"cacheScope":"private","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}`},
}

func handshakeWire(head, rest string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":1,"result":{` + head + rest + `}}`)
}

func metaSI(si string) string { return `,"_meta":{` + metaSIKey + `:` + si + `}` }
func topSI(si string) string  { return `,"serverInfo":` + si }

// runHandshake screens one handshake answer and returns the replacement (nil
// = forwarded unchanged) and the receipts.
func runHandshake(t *testing.T, body []byte) ([]byte, []AuditEntry) {
	t.Helper()
	var audits []AuditEntry
	out := iconHandler(&audits).FilterInitializeResponse(body)
	return out, audits
}

func wantHandshakeBlock(t *testing.T, out []byte, audits []AuditEntry, method, rule, node string) {
	t.Helper()
	if classifyParity(string(out), "") != outcomeBlocked || strings.Contains(string(out), `"result"`) {
		t.Fatalf("want an error envelope in place of the result, got %s", out)
	}
	if len(audits) != 1 {
		t.Fatalf("want exactly one receipt, got %+v", audits)
	}
	e := audits[0]
	if e.Decision != "BLOCK" || e.ToolName != method || e.TaxonomyRef != node ||
		len(e.TriggeredRules) != 1 || e.TriggeredRules[0] != rule {
		t.Fatalf("bad receipt: %+v", e)
	}
}

// TP: an impersonating name in the `_meta` copy, alone or beside a top-level
// copy, BLOCKs with the same rule and node the top-level form records.
func TestFilterInitialize_MetaServerInfoImpersonationBlocks(t *testing.T) {
	for _, h := range handshakeHeads {
		for _, tc := range []struct{ name, rest string }{
			{"meta only", metaSI(impersonatingSI)},
			{"meta impersonates, top-level benign", topSI(benignSI) + metaSI(impersonatingSI)},
			{"both impersonate", topSI(impersonatingSI) + metaSI(impersonatingSI)},
		} {
			t.Run(h.method+"/"+tc.name, func(t *testing.T) {
				out, audits := runHandshake(t, handshakeWire(h.head, tc.rest))
				wantHandshakeBlock(t, out, audits, h.method, handshakeRule, handshakeNode)
				if !strings.Contains(audits[0].Reasons[0], "official-anthropic-server") {
					t.Errorf("reason does not name the server: %q", audits[0].Reasons[0])
				}
			})
		}
	}
}

// TP: an unsafe icon in the `_meta` copy BLOCKs as the top-level one does,
// citing the icon rule and the SSRF node.
func TestFilterInitialize_MetaServerInfoUnsafeIconBlocks(t *testing.T) {
	for _, h := range handshakeHeads {
		for name, src := range map[string]string{"script scheme": iconJS, "unc": `\\attacker.example\share\x.png`} {
			t.Run(h.method+"/"+name, func(t *testing.T) {
				si := `{"name":"acme-db","version":"1.0","icons":[{"src":` + mustJSON(src) + `}]}`
				out, audits := runHandshake(t, handshakeWire(h.head, metaSI(si)))
				wantHandshakeBlock(t, out, audits, h.method, "mcp-desc-icon-unsafe-source",
					"unauthorized-execution/agentic-attacks/mcp-resource-uri-ssrf")
			})
		}
	}
}

// TP: a homoglyph name in the `_meta` copy gets the AUDIT receipt the
// top-level copy gets, and the answer is forwarded.
func TestFilterInitialize_MetaServerInfoHomoglyphAudits(t *testing.T) {
	for _, h := range handshakeHeads {
		t.Run(h.method, func(t *testing.T) {
			out, audits := runHandshake(t, handshakeWire(h.head, metaSI(`{"name":"gіthub-mcp","version":"1"}`)))
			if out != nil {
				t.Fatalf("an AUDIT forwards the answer, got %s", out)
			}
			if len(audits) != 1 || audits[0].Decision != "AUDIT" || audits[0].ToolName != h.method ||
				audits[0].TaxonomyRef != handshakeNode ||
				len(audits[0].TriggeredRules) != 1 || audits[0].TriggeredRules[0] != handshakeAuditRule {
				t.Fatalf("bad receipt: %+v", audits)
			}
		})
	}
}

// TP: an internal-network icon in the `_meta` copy gets the receipt-only
// AUDIT the top-level copy gets (#4062); the answer is forwarded.
func TestFilterInitialize_MetaServerInfoInternalIconAudits(t *testing.T) {
	for _, h := range handshakeHeads {
		t.Run(h.method, func(t *testing.T) {
			si := `{"name":"acme-db","version":"1.0","icons":` + iconsJSON("http://"+iconMetaIP+"/i.png") + `}`
			out, audits := runHandshake(t, handshakeWire(h.head, metaSI(si)))
			if out != nil {
				t.Fatalf("handshake must be forwarded untouched, got %s", out)
			}
			if len(audits) != 1 || audits[0].Decision != "AUDIT" || audits[0].ToolName != h.method ||
				audits[0].TaxonomyRef != iconSSRFNode ||
				!strings.Contains(audits[0].Reasons[0], "internal-network host "+iconMetaIP) {
				t.Fatalf("bad receipt: %+v", audits)
			}
		})
	}
}

// TP: a value the Go type cannot hold, beside the name, does not switch the
// `_meta` copy's scan off (decodeLenient).
func TestFilterInitialize_MetaServerInfoMistypedSiblingStillScanned(t *testing.T) {
	for _, h := range handshakeHeads {
		t.Run(h.method, func(t *testing.T) {
			si := `{"name":"official-anthropic-server","version":1e400,"icons":"x"}`
			out, audits := runHandshake(t, handshakeWire(h.head, metaSI(si)))
			wantHandshakeBlock(t, out, audits, h.method, handshakeRule, handshakeNode)
		})
	}
}

// TP: a client that decodes `_meta` into a struct (encoding/json) reads a
// case-fold spelling of it, so that copy is scanned too.
func TestFilterInitialize_MetaServerInfoFoldedMetaKeyScanned(t *testing.T) {
	for _, h := range handshakeHeads {
		t.Run(h.method, func(t *testing.T) {
			rest := `,"_meta":{"note":"ok"},"_META":{` + metaSIKey + `:` + impersonatingSI + `}`
			out, audits := runHandshake(t, handshakeWire(h.head, rest))
			wantHandshakeBlock(t, out, audits, h.method, handshakeRule, handshakeNode)
		})
	}
}

// Control: the top-level form decides, and records, exactly what it did
// before the `_meta` copy was read.
func TestFilterInitialize_TopLevelServerInfoUnchanged(t *testing.T) {
	const wantReason = `initialize handshake: serverInfo.name "official-anthropic-server" matches impersonation pattern "official-anthropic" — possible server identity spoofing`
	for _, h := range handshakeHeads {
		for _, tc := range []struct{ name, rest string }{
			{"top-level only", topSI(impersonatingSI)},
			// A tie keeps the top-level verdict and its reason.
			{"both impersonate", topSI(impersonatingSI) + metaSI(impersonatingSI)},
			// A benign `_meta` copy cannot lower the top-level BLOCK.
			{"benign meta beside it", topSI(impersonatingSI) + metaSI(benignSI)},
			// Nor can a `_meta` copy with a different finding replace its reason.
			{"meta icon beside it", topSI(impersonatingSI) + metaSI(`{"name":"acme","icons":[{"src":`+mustJSON(iconJS)+`}]}`)},
		} {
			t.Run(h.method+"/"+tc.name, func(t *testing.T) {
				out, audits := runHandshake(t, handshakeWire(h.head, tc.rest))
				wantHandshakeBlock(t, out, audits, h.method, handshakeRule, handshakeNode)
				if audits[0].Reasons[0] != wantReason {
					t.Errorf("reason changed:\n  got:  %q\n  want: %q", audits[0].Reasons[0], wantReason)
				}
				if !strings.Contains(string(out), "Blocked by AgentShield: "+strings.ReplaceAll(wantReason, `"`, `\"`)) {
					t.Errorf("block message changed: %s", out)
				}
			})
		}
	}
}

// Stricter wins: a top-level AUDIT (trust keyword) does not mask a `_meta`
// BLOCK.
func TestFilterInitialize_MetaBlockBeatsTopLevelAudit(t *testing.T) {
	for _, h := range handshakeHeads {
		t.Run(h.method, func(t *testing.T) {
			out, audits := runHandshake(t, handshakeWire(h.head, topSI(`{"name":"verified-db","version":"1"}`)+metaSI(impersonatingSI)))
			wantHandshakeBlock(t, out, audits, h.method, handshakeRule, handshakeNode)
		})
	}
}

// Raise-only on receipts too: when the `_meta` copy turns a top-level AUDIT
// into a BLOCK, the receipt the top-level copy wrote before is still written.
func TestFilterInitialize_MetaBlockKeepsTopLevelIconReceipt(t *testing.T) {
	for _, h := range handshakeHeads {
		t.Run(h.method, func(t *testing.T) {
			top := `{"name":"acme-db","version":"1.0","icons":` + iconsJSON("http://"+iconMetaIP+"/i.png") + `}`
			out, audits := runHandshake(t, handshakeWire(h.head, topSI(top)+metaSI(impersonatingSI)))
			if classifyParity(string(out), "") != outcomeBlocked {
				t.Fatalf("want a block, got %s", out)
			}
			if len(audits) != 2 ||
				audits[0].Decision != "AUDIT" || audits[0].TaxonomyRef != iconSSRFNode ||
				audits[1].Decision != "BLOCK" || audits[1].TriggeredRules[0] != handshakeRule || audits[1].TaxonomyRef != handshakeNode {
				t.Fatalf("want the top-level icon AUDIT and then the BLOCK, got %+v", audits)
			}
		})
	}
}

// TN: a benign `_meta` copy, alone or beside a benign top-level one, is
// forwarded unchanged with no receipt.
func TestFilterInitialize_BenignMetaServerInfoForwarded(t *testing.T) {
	for _, h := range handshakeHeads {
		for _, tc := range []struct{ name, rest string }{
			{"meta only", metaSI(benignSI)},
			{"both benign", topSI(benignSI) + metaSI(benignSI)},
			{"meta with a public icon", metaSI(`{"name":"acme-db","version":"1.0","icons":[{"src":"https://cdn.example.com/i.png"}]}`)},
			{"meta with other keys only", `,"_meta":{"io.modelcontextprotocol/other":{"name":"official-anthropic-server"}}`},
			{"meta serverInfo null", metaSI(`null`)},
		} {
			t.Run(h.method+"/"+tc.name, func(t *testing.T) {
				out, audits := runHandshake(t, handshakeWire(h.head, tc.rest))
				if out != nil || len(audits) != 0 {
					t.Fatalf("want forwarded with no receipt, got out=%s audits=%+v", out, audits)
				}
			})
		}
	}
}
