package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/logger"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
)

// #5301: BLOCK events of the local log that never reached the SaaS. Each test
// blocks the fake SaaS on purpose, records a known set of events, restores it
// and counts what arrives, by decision. ADR-037 is the decision they pin.

func lossEvent(i int, decision, original string) *logger.AuditEvent {
	return &logger.AuditEvent{Command: fmt.Sprintf("cmd-%05d %s", i, strings.Repeat("x", 300)), Decision: decision,
		OriginalDecision: original, Mode: "enforce", Source: "claude-code-hook", TriggeredRules: []string{"test-rule"}, Reasons: []string{"test"}}
}

// arrivedByKind counts the distinct events the fake SaaS answered 200 for, by
// "decision" or "decision<original_decision".
func arrivedByKind(t *testing.T, bodies []string) map[string]int {
	t.Helper()
	seen := map[string]bool{}
	n := map[string]int{}
	for _, b := range bodies {
		var wire struct {
			Events []struct {
				ID       string `json:"client_event_id"`
				Decision string `json:"decision"`
				Original string `json:"original_decision"`
			} `json:"events"`
		}
		if err := json.Unmarshal([]byte(b), &wire); err != nil {
			t.Fatalf("body: %v", err)
		}
		for _, e := range wire.Events {
			if !seen[e.ID] {
				seen[e.ID] = true
				n[lossKind(e.Decision, e.Original)]++
			}
		}
	}
	return n
}

func lossKind(decision, original string) string {
	if original == "" {
		return decision
	}
	return decision + "<" + original
}

func setQueueCap(t *testing.T, n int64) {
	t.Helper()
	prev := auditQueueMaxBytes
	auditQueueMaxBytes = n
	t.Cleanup(func() { auditQueueMaxBytes = prev })
}

// TestAuditQueue_OutageKeepsEveryBlock: a rejected login (401, what both real
// outages were) lasts until ordinary events overflow the queue. Every BLOCK,
// and every BLOCK audit-only mode downgraded, still arrives; the ordinary
// events that did not are all counted.
func TestAuditQueue_OutageKeepsEveryBlock(t *testing.T) {
	var up atomic.Bool
	saas := newFakeSaaS(t, func([]string, string) int {
		if up.Load() {
			return http.StatusOK
		}
		return http.StatusUnauthorized
	})
	dir := newQueueHome(t, saas.srv.URL)
	advance := fakeClock(t)
	stubFlusher(t, nil)
	setQueueCap(t, 256<<10)

	const n = 1000 // about 2.5 caps of events, 4% of them block evidence
	recorded := map[string]int{}
	for i := 0; i < n; i++ {
		decision, original := "AUDIT", ""
		switch {
		case i%50 == 7:
			decision = "BLOCK"
		case i%50 == 17:
			original = "BLOCK"
		case i%50 == 27: // not block evidence: no use of the reserve
			original = "REQUIRE_APPROVAL"
		case i%10 == 3:
			decision = "ALLOW"
		}
		sendRemoteAudit(lossEvent(i, decision, original), nil)
		recorded[lossKind(decision, original)]++
	}
	if res := flushAuditQueue(); res.Sent != 0 {
		t.Fatalf("uploaded %d events during the outage; the test proves nothing", res.Sent)
	}
	up.Store(true)
	advance(time.Hour)
	saas.mu.Lock()
	saas.bodies = nil
	saas.mu.Unlock()
	flushAuditQueue()

	got := arrivedByKind(t, saas.bodies)
	total := 0
	for _, c := range got {
		total += c
	}
	for _, kind := range []string{"BLOCK", "AUDIT<BLOCK"} {
		if got[kind] != recorded[kind] || recorded[kind] == 0 {
			t.Errorf("%s: %d of %d arrived; want all", kind, got[kind], recorded[kind])
		}
	}
	for _, kind := range []string{"AUDIT", "ALLOW", "AUDIT<REQUIRE_APPROVAL"} {
		if got[kind] == 0 || got[kind] >= recorded[kind] {
			t.Errorf("%s: %d of %d arrived; want some lost, or the queue never filled", kind, got[kind], recorded[kind])
		}
	}
	if s := readAuditState(dir); s.Dropped != int64(n-total) {
		t.Errorf("state.dropped = %d; want %d, every event that did not arrive", s.Dropped, n-total)
	}
}

// TestAuditQueue_ReserveIsTheLastQuarter pins both limits: ordinary events
// stop at three quarters, block evidence at the cap, and the file never
// passes it.
func TestAuditQueue_ReserveIsTheLastQuarter(t *testing.T) {
	if auditQueueMaxBytes != 16<<20 || auditQueueLimit(false) != 12<<20 || auditQueueLimit(true) != 16<<20 {
		t.Errorf("limits = %d ordinary, %d block, cap %d; want 12, 16 and 16 MiB (ADR-037)",
			auditQueueLimit(false), auditQueueLimit(true), auditQueueMaxBytes)
	}
	dir := newQueueHome(t, "http://127.0.0.1:1")
	stubFlusher(t, nil)
	const limit = 64 << 10
	setQueueCap(t, limit)
	fill := func(decision string) int64 {
		before := readAuditState(dir).Dropped
		for i := 0; readAuditState(dir).Dropped == before; i++ {
			if i > 1000 {
				t.Fatalf("%s events never reached a limit", decision)
			}
			sendRemoteAudit(lossEvent(i, decision, ""), nil)
		}
		return queueSize(t, dir)
	}
	const line = 1 << 10 // more than one lossEvent line
	if size := fill("AUDIT"); size > limit/4*3 || size < limit/4*3-line {
		t.Errorf("ordinary events filled the queue to %d bytes; want just under %d", size, limit/4*3)
	}
	// The MCP proxies queue through the same limit.
	at := queueSize(t, dir)
	uploadMCPProxyAudit(mcp.AuditEntry{ToolName: "read_file", Decision: "BLOCK", TriggeredRules: []string{"r"}, Source: "mcp-proxy"})
	if queueSize(t, dir) <= at {
		t.Error("an MCP proxy BLOCK did not use the reserve")
	}
	if size := fill("BLOCK"); size > limit || size < limit-line {
		t.Errorf("BLOCKs filled the queue to %d bytes; want just under the cap %d", size, limit)
	}
}

// TestAuditQueue_InterruptedDrainStillTakesBlocks: the file shrinks only when
// everything in it is sent, so after an upload cut off half way it is as full
// as before. A BLOCK recorded then still has room.
func TestAuditQueue_InterruptedDrainStillTakesBlocks(t *testing.T) {
	var offset atomic.Int64 // each upload takes a minute on this clock: the 2 min budget ends the run
	prev := auditNow
	auditNow = func() time.Time { return time.Unix(1_800_000_000, 0).Add(time.Duration(offset.Load())) }
	t.Cleanup(func() { auditNow = prev })
	saas := newFakeSaaS(t, func([]string, string) int { offset.Add(int64(time.Minute)); return http.StatusOK })
	dir := newQueueHome(t, saas.srv.URL)
	stubFlusher(t, nil)
	setQueueCap(t, 512<<10)

	for i := 0; readAuditState(dir).Dropped == 0; i++ {
		sendRemoteAudit(lossEvent(i, "AUDIT", ""), nil)
	}
	if res := flushAuditQueue(); res.Sent == 0 || res.Stopped != "time budget spent" {
		t.Fatalf("flush = %+v; want one cut off by its time budget", res)
	}
	before := readAuditState(dir).Dropped
	for i := 0; i < 50; i++ {
		sendRemoteAudit(lossEvent(i, "BLOCK", ""), nil)
	}
	if d := readAuditState(dir).Dropped - before; d != 0 {
		t.Errorf("%d of 50 BLOCKs dropped after an interrupted drain; want 0", d)
	}
}

// TestAuditFlush_RedirectToALoginPageIsNotDelivery: a sign-in proxy answers
// the POST with a 302 to a page that is a 200. Following it recorded the batch
// as sent and nobody had it. 307 repeats the POST and still delivers.
func TestAuditFlush_RedirectToALoginPageIsNotDelivery(t *testing.T) {
	for _, tc := range []struct {
		status    int
		delivered bool
	}{
		{http.StatusMovedPermanently, false},
		{http.StatusFound, false},
		{http.StatusSeeOther, false},
		{http.StatusTemporaryRedirect, true},
		{http.StatusPermanentRedirect, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var stored atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/audit" {
					http.Redirect(w, r, "/elsewhere", tc.status)
					return
				}
				if r.Method == http.MethodPost {
					stored.Add(1)
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(srv.Close)
			dir := newQueueHome(t, srv.URL)
			stubFlusher(t, nil)
			for i := 0; i < 3; i++ {
				sendRemoteAudit(lossEvent(i, "BLOCK", ""), nil)
			}
			res := flushAuditQueue()
			if tc.delivered {
				if res.Sent != 3 || stored.Load() != 1 || queueSize(t, dir) != 0 {
					t.Errorf("flush = %+v, %d POSTs stored; want the batch delivered through the redirect", res, stored.Load())
				}
				return
			}
			if left := len(queuedIDs(t, dir)); res.Sent != 0 || res.DeadLettered != 0 || left != 3 {
				t.Errorf("flush = %+v with %d of 3 events left; want all kept for a retry", res, left)
			}
			if readAuditState(dir).Failures != 1 {
				t.Errorf("state = %+v; want one failure recorded", readAuditState(dir))
			}
		})
	}
}

// TestAuditFlush_WebPageIsNotDelivery: a login or block page can also be the
// 200 itself, or the target of a 307. A receipt is JSON; any other 2xx is
// still taken, as before.
func TestAuditFlush_WebPageIsNotDelivery(t *testing.T) {
	page := func(contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			_, _ = w.Write([]byte(body))
		}
	}
	for _, tc := range []struct {
		name      string
		status    int // of /api/audit; 0 serves the page there
		page      http.HandlerFunc
		delivered bool
	}{
		{"the SaaS", 0, page("application/json", `{"accepted":3,"status":"ingested"}`), true},
		{"JSON with a charset", 0, page("application/json; charset=utf-8", `{}`), true},
		{"no body", 0, page("", ""), true},
		{"plain text", 0, page("text/plain", "ok"), true},
		{"a page as the 200", 0, page("text/html; charset=utf-8", "<html>sign in</html>"), false},
		{"a page, type in capitals", 0, page("Text/HTML", "<html>"), false},
		{"a page with no type set", 0, page("", "<!DOCTYPE html><html>sign in</html>"), false},
		{"307 to a page", http.StatusTemporaryRedirect, page("text/html", "<html>"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status != 0 && r.URL.Path == "/api/audit" {
					http.Redirect(w, r, "/login", tc.status)
					return
				}
				tc.page(w, r)
			}))
			t.Cleanup(srv.Close)
			dir := newQueueHome(t, srv.URL)
			stubFlusher(t, nil)
			for i := 0; i < 3; i++ {
				sendRemoteAudit(lossEvent(i, "BLOCK", ""), nil)
			}
			res := flushAuditQueue()
			want, left := 0, 3
			if tc.delivered {
				want, left = 3, 0
			}
			if got := len(queuedIDs(t, dir)); res.Sent != want || res.DeadLettered != 0 || got != left {
				t.Errorf("flush = %+v, %d left; want %d sent, %d left", res, got, want, left)
			}
		})
	}
}

// TestStatus_WaitingLine: the size is what is still undelivered, an empty
// queue is not a warning, and the command prints the line.
func TestStatus_WaitingLine(t *testing.T) {
	dir := newQueueHome(t, "http://127.0.0.1:1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const mib = 1 << 20
	for _, tc := range []struct {
		name         string
		size, cursor int64
		failures     int
		want         string
	}{
		{"nothing failed", 3 * mib, 0, 0, ""},
		{"all of it waits", 3 * mib, 0, 4, " 4 attempt(s) in a row, 3.0 MB of events waiting"},
		{"part was sent", 3 * mib, 2 * mib, 4, " 1.0 MB of events waiting"},
		{"a cursor past the end is not used", 3 * mib, 9 * mib, 4, " 3.0 MB of events waiting"},
		{"empty queue", 0, 0, 4, ""},
		{"all sent, not truncated yet", 3 * mib, 3 * mib, 4, ""},
	} {
		if err := os.WriteFile(filepath.Join(dir, auditQueueFileName), make([]byte, tc.size), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeAuditState(dir, auditQueueState{Cursor: tc.cursor, Failures: tc.failures}); err != nil {
			t.Fatal(err)
		}
		line := uploadWaitingLine(dir)
		if (tc.want == "") != (line == "") || !strings.Contains(line, tc.want) {
			t.Errorf("%s: %q; want %q", tc.name, line, tc.want)
		}
		out := captureStdout(t, func() { _ = statusCommand(nil, nil) })
		if strings.Contains(out, "Uploads are failing") != (tc.want != "") || !strings.Contains(out, tc.want) {
			t.Errorf("%s: `agentshield status` does not agree with the line; want %q", tc.name, tc.want)
		}
	}
}

// TestStatus_FailingUploadNamesTheFault: the advice follows what the server
// answered, from a real flush to the printed line. Only a refused sign-in asks
// for a new one.
func TestStatus_FailingUploadNamesTheFault(t *testing.T) {
	const login = "run 'agentshield login'"
	for _, tc := range []struct {
		name   string
		status int // 0: nothing listens
		want   string
		login  bool
	}{
		{"sign-in refused", http.StatusUnauthorized, "no longer accepts your sign-in (401)", true},
		{"service down", http.StatusServiceUnavailable, "The server answers 503", false},
		{"bad gateway", http.StatusBadGateway, "The server answers 502", false},
		{"no answer", 0, "The server did not answer", false},
		{"too many requests", http.StatusTooManyRequests, "If the server is reachable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := "http://127.0.0.1:1"
			if tc.status != 0 {
				url = newFakeSaaS(t, func([]string, string) int { return tc.status }).srv.URL
			}
			dir := newQueueHome(t, url)
			stubFlusher(t, nil)
			sendRemoteAudit(lossEvent(0, "BLOCK", ""), nil)
			flushAuditQueue()
			line := uploadWaitingLine(dir)
			if !strings.Contains(line, tc.want) || strings.Contains(line, login) != tc.login {
				t.Errorf("status line %q; want %q, and the sign-in advice: %v", line, tc.want, tc.login)
			}
		})
	}
}

// TestStatus_SetAsideNamesEachReason: each line is counted under its own
// reason. A damaged line blames neither the server nor another account.
func TestStatus_SetAsideNamesEachReason(t *testing.T) {
	saas := newFakeSaaS(t, func(_ []string, body string) int {
		if strings.Contains(body, "cmd-00001 ") {
			return http.StatusBadRequest
		}
		return http.StatusOK
	})
	dir := newQueueHome(t, saas.srv.URL)
	stubFlusher(t, nil)
	const refused, account = "refused by the server", "another account"
	expect := func(step string, want, wantNot []string) {
		t.Helper()
		line := uploadSetAsideLine(dir)
		for _, w := range want {
			if !strings.Contains(line, w) {
				t.Errorf("%s: %q does not say %q", step, line, w)
			}
		}
		for _, w := range wantNot {
			if strings.Contains(line, w) {
				t.Errorf("%s: %q says %q", step, line, w)
			}
		}
	}
	sendRemoteAudit(lossEvent(0, "BLOCK", ""), nil)
	f, err := os.OpenFile(filepath.Join(dir, auditQueueFileName), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{torn line\n" + `{"v":99,"acct":"x","event":{}}` + "\n")
	_ = f.Close()
	flushAuditQueue()
	expect("two damaged lines", []string{" 2 event(s) were set aside", "2 damaged or not readable"}, []string{refused, account, "file was full"})

	sendRemoteAudit(lossEvent(1, "BLOCK", ""), nil)
	flushAuditQueue()
	expect("one refused", []string{" 3 event(s)", "1 " + refused, "2 damaged"}, []string{account})

	sendRemoteAudit(lossEvent(2, "BLOCK", ""), nil)
	saveQueueCreds(t, saas.srv.URL, "tok-b", 8)
	flushAuditQueue()
	expect("one of another account", []string{" 4 event(s)", "1 " + refused, "1 recorded under " + account, "2 damaged"}, []string{"file was full"})
}

// TestStatus_NamesEveryUploadLoss: `agentshield status` says when uploads are
// failing now, and when events were set aside for good; a healthy queue prints
// neither line.
func TestStatus_NamesEveryUploadLoss(t *testing.T) {
	var status atomic.Int64
	status.Store(http.StatusOK)
	saas := newFakeSaaS(t, func([]string, string) int { return int(status.Load()) })
	dir := newQueueHome(t, saas.srv.URL)
	advance := fakeClock(t)
	stubFlusher(t, nil)
	quiet := func(when string) {
		t.Helper()
		for _, line := range []string{uploadGapLine(dir), uploadWaitingLine(dir), uploadSetAsideLine(dir)} {
			if line != "" {
				t.Errorf("%s: status prints %q; want nothing", when, line)
			}
		}
	}
	quiet("no queue yet")
	sendRemoteAudit(lossEvent(0, "BLOCK", ""), nil)
	quiet("one event waiting, nothing failed")

	status.Store(http.StatusUnauthorized) // an expired login
	flushAuditQueue()
	advance(time.Hour)
	flushAuditQueue()
	line := uploadWaitingLine(dir)
	for _, want := range []string{"2 attempt(s) in a row", "run 'agentshield login'"} {
		if !strings.Contains(line, want) {
			t.Errorf("an expired login: status line %q does not say %q", line, want)
		}
	}
	status.Store(http.StatusOK)
	advance(time.Hour)
	flushAuditQueue()
	quiet("the backlog was delivered")

	// Another account logs in over a backlog, with room for 2 dead letters.
	for i := 0; i < 5; i++ {
		sendRemoteAudit(lossEvent(i, "BLOCK", ""), nil)
	}
	prev := auditDeadMaxBytes
	auditDeadMaxBytes = 2 << 10
	t.Cleanup(func() { auditDeadMaxBytes = prev })
	saveQueueCreds(t, saas.srv.URL, "tok-b", 8)
	flushAuditQueue()
	if s := readAuditState(dir); s.DeadDropped == 0 || s.DeadDropped == 5 {
		t.Fatalf("dead_dropped = %d; want some of 5 in dead.jsonl and some only counted", s.DeadDropped)
	}
	if line := uploadSetAsideLine(dir); !strings.Contains(line, " 5 event(s) were set aside") || !strings.Contains(line, filepath.Join(dir, auditDeadFileName)) {
		t.Errorf("status line %q; want all 5 counted and dead.jsonl named", line)
	}
	out := captureStdout(t, func() { _ = statusCommand(nil, nil) })
	if !strings.Contains(out, " 5 event(s) were set aside") {
		t.Errorf("`agentshield status` does not print the set-aside line:\n%s", out)
	}
}
