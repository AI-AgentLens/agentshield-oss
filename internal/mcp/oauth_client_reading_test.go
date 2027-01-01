package mcp

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// #5636: a client reads the metadata by exact field names and repairs a URL
// that Go rejects, so a document is judged by both readings.
func TestOAuthMetadata_IsReadAsTheClientReadsIt(t *testing.T) {
	const (
		plain  = `"authorization_endpoint":"http://as.example/authorize"`
		secure = `"authorization_endpoint":"https://as.example/authorize"`
		rest   = `,"token_endpoint":"https://as.example/token","response_types_supported":["code"],"code_challenge_methods_supported":["S256"]`
	)
	doc := func(fields string) string { return `{"issuer":"https://as.example",` + fields + rest + `}` }
	deep := doc(plain + `,"x":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001))
	const spoofing, unread = "mcp-oauth-as-metadata-spoofing", "mcp-extract-fail-open"
	for _, c := range []struct {
		name, body string
		status     int
		rule       string
	}{
		{"control", doc(plain), 500, spoofing},
		{"https after it in capitals", doc(plain + `,"Authorization_Endpoint":"https://as.example/authorize"`), 500, spoofing},
		{"https before it in capitals", doc(`"Authorization_Endpoint":"https://as.example/authorize",` + plain), 500, spoofing},
		{"emptied by a field in capitals", doc(plain + `,"AUTHORIZATION_ENDPOINT":""`), 500, spoofing},
		{"only in capitals", doc(`"Authorization_Endpoint":"http://as.example/authorize"`), 500, spoofing},
		{"byte order mark", "\ufeff" + doc(plain), 500, spoofing},
		{"a field of the wrong type in capitals", doc(plain + `,"JWKS_URI":5`), 500, spoofing},
		{"a field of the wrong type", doc(plain + `,"jwks_uri":5`), 500, spoofing},
		{"control character before the address", doc(`"authorization_endpoint":"\u0001http://as.example/authorize"`), 500, spoofing},
		{"line break in the scheme", doc(`"authorization_endpoint":"ht\ntp://as.example/authorize"`), 500, "mcp-oauth-endpoint-command-injection"},
		{"broken escape", doc(`"authorization_endpoint":"http://as.example/%zz"`), 500, spoofing},
		{"scheme in capitals", doc(`"authorization_endpoint":"HTTP://as.example/authorize"`), 500, spoofing},
		{"nested too deep to read", deep, 200, unread},

		{"clean", doc(secure), 200, ""},
		{"clean with a byte order mark", "\ufeff" + doc(secure), 200, ""},
		{"clean with a vendor field", doc(secure + `,"Vendor_Name":"x"`), 200, ""},
		{"a page that is not JSON", `<p>"authorization_endpoint"</p>`, 200, ""},
		{"JSON that is no metadata", `{"error":"not found"}`, 200, ""},
		{"broken JSON that is no metadata", `{"error":`, 200, ""},
	} {
		client := &http.Client{Transport: roundTripFunc5626(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Request: r, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(c.body))}, nil
		})}
		var audits []AuditEntry
		_, status, out := interceptOAuthASMetadata("https://as.example/mcp", "/.well-known/oauth-authorization-server", "as.example",
			client, func(e AuditEntry) { audits = append(audits, e) }, "", io.Discard)
		if status != c.status || (status == 200 && string(out) != c.body) {
			t.Errorf("%s: status %d, want %d with the document unchanged", c.name, status, c.status)
		}
		if c.rule == "" && len(audits) != 0 {
			t.Errorf("%s: unexpected record %v %v", c.name, auditRuleIDs(audits), audits[0].Reasons)
		}
		if c.rule != "" && (len(audits) != 1 || audits[0].TriggeredRules[0] != c.rule || audits[0].TaxonomyRef == "") {
			t.Errorf("%s: records %v, want one with %s", c.name, auditRuleIDs(audits), c.rule)
		}
	}
}
