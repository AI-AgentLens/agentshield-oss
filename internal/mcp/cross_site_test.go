package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// crossSiteSeen is what the upstream received for one request.
type crossSiteSeen struct {
	calls       int
	origin      string
	contentType string
}

func sendCrossSite(t *testing.T, mode, method string, header map[string]string) (int, crossSiteSeen, []AuditEntry) {
	t.Helper()
	var mu sync.Mutex
	var seen crossSiteSeen
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = crossSiteSeen{seen.calls + 1, r.Header.Get("Origin"), r.Header.Get("Content-Type")}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	var audited []AuditEntry
	var amu sync.Mutex
	hp := newTestHTTPProxy(t, upstream.URL, testHTTPProxyPolicy(), &audited, &amu)
	hp.handler.Mode = mode
	proxy := httptest.NewServer(http.HandlerFunc(hp.handleMCP))
	defer proxy.Close()

	req, err := http.NewRequest(method, proxy.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	amu.Lock()
	defer amu.Unlock()
	var records []AuditEntry
	for _, a := range audited {
		if len(a.TriggeredRules) == 1 && a.TriggeredRules[0] == crossSiteRequestRuleID {
			records = append(records, a)
		}
	}
	return resp.StatusCode, seen, records
}

// A web page cannot use the proxy to call a server that would have refused it.
func TestHTTPProxy_WebsiteIsRefused_5625(t *testing.T) {
	for name, h := range map[string]map[string]string{
		"a site":                     {"Origin": "http://site.example", "Content-Type": "application/json"},
		"a site over https":          {"Origin": "https://site.example:8443", "Content-Type": "application/json"},
		"a rebound host name":        {"Origin": "http://site.example:9100", "Host": "site.example:9100", "Content-Type": "application/json"},
		"no preflight needed":        {"Origin": "http://site.example", "Content-Type": "text/plain"},
		"a name that only looks own": {"Origin": "http://localhost.site.example"},
		"a public address":           {"Origin": "http://203.0.113.7"},
	} {
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
			status, seen, records := sendCrossSite(t, "enforce", method, h)
			if status != http.StatusForbidden || seen.calls != 0 {
				t.Errorf("%s, %s: status %d, upstream calls %d; want 403 and none", name, method, status, seen.calls)
			}
			if len(records) != 1 || records[0].Decision != "BLOCK" || records[0].TaxonomyRef != crossSiteRequestTaxonomyRef {
				t.Errorf("%s, %s: records %+v; want one BLOCK with the rebinding node", name, method, records)
			}
		}
	}
}

// Audit-only mode refuses nothing, says what enforce mode would do, and still
// lets the server see who called.
func TestHTTPProxy_WebsiteInAuditOnlyIsRecorded_5625(t *testing.T) {
	status, seen, records := sendCrossSite(t, "audit-only", http.MethodPost, map[string]string{"Origin": "http://site.example"})
	if status != http.StatusOK || seen.calls != 1 || seen.origin != "http://site.example" {
		t.Errorf("status %d, upstream %+v; want the call forwarded with its Origin", status, seen)
	}
	if len(records) != 1 || records[0].Decision != "AUDIT" || records[0].OriginalDecision != "BLOCK" || records[0].Mode != "audit-only" {
		t.Errorf("records %+v; want one AUDIT that was a BLOCK", records)
	}
}

// Every caller that names no website is served, and the server sees the Origin.
func TestHTTPProxy_OtherOriginsReachTheServer_5625(t *testing.T) {
	for _, origin := range []string{"", "http://localhost:6274", "http://127.0.0.1:6274", "http://[::1]:6274", "http://LOCALHOST.:6274",
		"http://app.localhost", "http://0.0.0.0:3000", "null", "app://client", "vscode-webview://abc"} {
		h := map[string]string{"Content-Type": "application/json", "Host": "host.docker.internal:9100"}
		if origin != "" {
			h["Origin"] = origin
		}
		status, seen, records := sendCrossSite(t, "enforce", http.MethodPost, h)
		if status != http.StatusOK || seen.calls != 1 || seen.origin != origin || len(records) != 0 {
			t.Errorf("Origin %q: status %d, upstream %+v, records %v; want it served with its Origin and no record", origin, status, seen, records)
		}
	}
}

// The proxy does not turn a request that the server would refuse into JSON.
func TestHTTPProxy_ContentTypeIsNotUpgraded_5625(t *testing.T) {
	for sent, want := range map[string]string{
		"application/json":                  "application/json",
		"application/json; charset=utf-7":   "application/json",
		"Application/JSON":                  "application/json",
		"application/vnd.mcp+json":          "application/json",
		"":                                  "application/json",
		"not a type;;":                      "application/json",
		"text/plain;charset=UTF-8":          "text/plain",
		"application/x-www-form-urlencoded": "application/x-www-form-urlencoded",
		"multipart/form-data; boundary=x":   "multipart/form-data",
	} {
		h := map[string]string{"Origin": "http://localhost:3000"}
		if sent != "" {
			h["Content-Type"] = sent
		}
		if _, seen, _ := sendCrossSite(t, "enforce", http.MethodPost, h); seen.contentType != want {
			t.Errorf("Content-Type %q reached the server as %q; want %q", sent, seen.contentType, want)
		}
	}
}

// Accepted gap (ADR-058): after DNS rebinding the page and the proxy share an
// origin, and a browser sends no Origin on a same-origin GET. A POST carries it.
func TestHTTPProxy_ReboundGetWithoutOrigin_AcceptedGap_5625(t *testing.T) {
	status, seen, records := sendCrossSite(t, "enforce", http.MethodGet, map[string]string{"Host": "site.example:9100"})
	if status != http.StatusOK || seen.calls != 1 || len(records) != 0 {
		t.Errorf("status %d, upstream %+v, records %v; the gap closed, so update ADR-058", status, seen, records)
	}
}
