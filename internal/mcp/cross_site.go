package mcp

import (
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A web page in the user's browser can send requests to a server on the user's
// own machine. A local MCP server refuses them by checking Origin and
// Content-Type. The HTTP proxy used to drop the first and rewrite the second, so
// a page could call tools through it that the server would have refused (#5625,
// ADR-058). Two things restore the server's position:
//
//   - a request that names a website as its Origin is refused here;
//   - every other Origin, and a Content-Type that is not JSON, reach the server
//     as the caller sent them, so its own check decides.

// crossSiteRequestRuleID is the rule id on the record of a request that a
// website sent to the proxy.
const crossSiteRequestRuleID = "mcp-cross-site-request"

const crossSiteRequestTaxonomyRef = "unauthorized-execution/agentic-attacks/mcp-local-server-dns-rebinding"

// websiteOrigin returns the Origin header of a request that a website sent: an
// http or https origin whose host is not this machine. A browser sets the header
// and a page cannot change it.
//
// Everything else is "" and is left to the server. No Origin is what the agent
// clients send. `null` and an app's own scheme name no site, and a page on this
// machine may be a developer's MCP inspector.
func websiteOrigin(h http.Header) string {
	for _, v := range h.Values("Origin") {
		u, err := url.Parse(strings.TrimSpace(v))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if ip := net.ParseIP(host); isLoopbackHost(host) || ip != nil && ip.IsUnspecified() {
			continue
		}
		return v
	}
	return ""
}

// refuseCrossSite answers a website's request with 403 and records it, before
// anything in it is evaluated or forwarded. In audit-only mode it only records,
// and reports false.
func (hp *HTTPProxy) refuseCrossSite(w http.ResponseWriter, r *http.Request) bool {
	origin := websiteOrigin(r.Header)
	if origin == "" {
		return false
	}
	if len(origin) > 200 {
		origin = origin[:200]
	}
	entry := AuditEntry{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		ToolName:       "http-request",
		Decision:       "BLOCK",
		Flagged:        true,
		TriggeredRules: []string{crossSiteRequestRuleID},
		Reasons:        []string{fmt.Sprintf("a web page at %q sent this %s request to the local MCP proxy; an agent client sends no web origin", origin, r.Method)},
		Source:         "mcp-proxy",
		ServerName:     hp.cfg.ServerName,
		TaxonomyRef:    crossSiteRequestTaxonomyRef,
		Mode:           hp.handler.Mode,
	}
	refuse := !hp.handler.auditOnly()
	if !refuse {
		entry.Decision, entry.OriginalDecision = "AUDIT", "BLOCK"
	}
	_, _ = fmt.Fprintf(hp.stderr, "[AgentShield MCP-HTTP] %s %s: %s\n", entry.Decision, crossSiteRequestRuleID, entry.Reasons[0])
	if hp.cfg.OnAudit != nil {
		hp.cfg.OnAudit(entry)
	}
	if refuse {
		http.Error(w, "Blocked by AgentShield: a web page may not call this MCP server", http.StatusForbidden)
	}
	return refuse
}

// upstreamContentType is the Content-Type a POST goes to the server with. A body
// the caller did not call JSON keeps its own type, because that is what a browser
// can send without asking first and what servers refuse. Parameters are dropped,
// so the server reads the bytes as the proxy did.
func upstreamContentType(h http.Header) string {
	const jsonType = "application/json"
	sent := h.Values("Content-Type")
	if len(sent) != 1 {
		return jsonType
	}
	t, _, err := mime.ParseMediaType(sent[0])
	if err != nil || strings.HasSuffix(t, "+json") {
		return jsonType
	}
	return t
}
