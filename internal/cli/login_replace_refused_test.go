package cli

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/auth"
	"github.com/spf13/cobra"
)

// `agentshield login` over a stored sign-in (#5301): it is replaced only when
// the server refuses it, and only once the new one is in hand. Everything
// here talks to a local server; the browser, clipboard and daemon are stubs.

type fakeLoginServer struct {
	srv      *httptest.Server
	me       func(w http.ResponseWriter, r *http.Request)
	token    func(poll int64) string // the device-token answer
	devCodes atomic.Int64
	polls    atomic.Int64
	uploaded atomic.Int64
}

const loginUser7 = `{"access_token":"tok-new","user":{"id":7,"email":"seven@example.com"}}`

func answer(status int, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = io.WriteString(w, body) }
}

func newFakeLogin(t *testing.T, me func(http.ResponseWriter, *http.Request), token func(int64) string) (*fakeLoginServer, string) {
	t.Helper()
	f := &fakeLoginServer{me: me, token: token}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/me":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer tok-a" {
				t.Errorf("sign-in check: %s with a wrong or missing token", r.Method)
			}
			f.me(w, r)
		case "/api/auth/device-code":
			f.devCodes.Add(1)
			_, _ = io.WriteString(w, `{"device_code":"d","user_code":"U","verification_url":"http://127.0.0.1:1/verify","expires_in":1,"interval":1}`)
		case "/api/auth/device-token":
			_, _ = io.WriteString(w, f.token(f.polls.Add(1)))
		case "/api/audit":
			if r.Header.Get("Authorization") != "Bearer tok-new" { // the old token is refused here too
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			f.uploaded.Add(int64(len(wireClientEventIDs(t, body))))
		}
	}))
	t.Cleanup(f.srv.Close)

	dir := newQueueHome(t, f.srv.URL) // signed in as user 7 with tok-a
	stubFlusher(t, nil)
	pb, pc, pu, ph, ps := loginOpenBrowser, loginCopyCode, loginPollUnit, heartbeatStart, loginServer
	loginOpenBrowser = func(string) bool { return true }
	loginCopyCode = func(string) bool { return false }
	loginPollUnit = 5 * time.Millisecond
	heartbeatStart = func() error { return nil }
	loginServer = "http://127.0.0.1:1" // the default server: must not be used
	t.Cleanup(func() {
		loginOpenBrowser, loginCopyCode, loginPollUnit, heartbeatStart, loginServer = pb, pc, pu, ph, ps
	})
	return f, dir
}

func readCredsFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(auth.CredentialsPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLogin_WorkingSignInIsKept(t *testing.T) {
	f, _ := newFakeLogin(t, answer(200, `{"id":7,"email":"x"}`), nil)
	before := readCredsFile(t)
	errOut := captureStderr(t, func() {
		if err := loginCommand(nil, nil); err != nil {
			t.Errorf("login: %v", err)
		}
	})
	if !strings.Contains(errOut, "Already logged in") || strings.Contains(errOut, "could not be checked") {
		t.Errorf("stderr = %q; want today's message", errOut)
	}
	if f.devCodes.Load() != 0 || readCredsFile(t) != before {
		t.Error("a working sign-in started a new one or changed the file")
	}
}

// Only a 401 is a refusal. Anything else leaves the question open, and login
// changes nothing.
func TestLogin_NoAnswerChangesNothing(t *testing.T) {
	for name, me := range map[string]func(http.ResponseWriter, *http.Request){
		"unreachable": nil,
		"503":         answer(503, ""),
		"403":         answer(403, ""),
		"proxy page":  answer(200, "<html>sign in</html>"),
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := newFakeLogin(t, me, nil)
			if me == nil {
				f.srv.Close()
			}
			before := readCredsFile(t)
			errOut := captureStderr(t, func() {
				if err := loginCommand(nil, nil); err != nil {
					t.Errorf("login: %v; a script that runs it must still succeed", err)
				}
			})
			if !strings.Contains(errOut, "Already logged in") || !strings.Contains(errOut, "could not be checked") {
				t.Errorf("stderr = %q; want today's message and that the sign-in could not be checked", errOut)
			}
			if f.devCodes.Load() != 0 || readCredsFile(t) != before {
				t.Error("login started a sign-in or changed the file without an answer")
			}
		})
	}
}

// TestLogin_RefusedIsReplacedAndTheBacklogArrives: the whole point. Events
// recorded before and during the sign-in are uploaded after it.
func TestLogin_RefusedIsReplacedAndTheBacklogArrives(t *testing.T) {
	f, dir := newFakeLogin(t, answer(401, ""), nil)
	before := readCredsFile(t)
	f.token = func(poll int64) string {
		if poll == 1 { // the hook runs while the person is in the browser
			if readCredsFile(t) != before {
				t.Error("the stored sign-in changed before the new one was in hand")
			}
			sendRemoteAudit(lossEvent(2, "BLOCK", ""), nil)
			return `{"error":"authorization_pending"}`
		}
		return loginUser7
	}
	sendRemoteAudit(lossEvent(1, "BLOCK", ""), nil)

	out := captureStdout(t, func() {
		if err := loginCommand(&cobra.Command{}, nil); err != nil {
			t.Errorf("login: %v", err)
		}
	})
	c, err := auth.Load()
	if err != nil || c == nil || c.Token != "tok-new" || c.Server != f.srv.URL {
		t.Fatalf("credentials = %+v, %v; want the new token on the stored server", c, err)
	}
	if strings.Contains(out, "will NOT be sent") {
		t.Errorf("same account, yet login warns about lost events:\n%s", out)
	}
	if res := flushAuditQueue(); res.Sent != 2 || res.DeadLettered != 0 || f.uploaded.Load() != 2 || queueSize(t, dir) != 0 {
		t.Errorf("flush = %+v, %d uploaded; want both events, the one recorded during the sign-in too", res, f.uploaded.Load())
	}
}

// TestLogin_StartsTheWaitingUpload: the old token's failures are forgotten
// with it. `status` is quiet at once and the uploader starts without waiting
// out the backoff.
func TestLogin_StartsTheWaitingUpload(t *testing.T) {
	f, dir := newFakeLogin(t, answer(401, ""), func(int64) string { return loginUser7 })
	sendRemoteAudit(lossEvent(1, "BLOCK", ""), nil)
	if err := updateAuditState(dir, func(s *auditQueueState) {
		s.Failures, s.HeadFailures, s.RetryAfter, s.Dropped = 181, 181, auditNow().Add(4*time.Minute).UnixMilli(), 5
	}); err != nil {
		t.Fatal(err)
	}
	if uploadWaitingLine(dir) == "" {
		t.Fatal("status is quiet before the login; the test proves nothing")
	}
	var atStart auditQueueState
	line := "no uploader started"
	spawns := stubFlusher(t, func() { atStart, line = readAuditState(dir), uploadWaitingLine(dir); flushAuditQueue() })
	captureStdout(t, func() {
		if err := loginCommand(nil, nil); err != nil {
			t.Errorf("login: %v", err)
		}
	})
	if spawns() != 1 || line != "" || atStart != (auditQueueState{Dropped: 5}) {
		t.Errorf("%d uploader(s), state %+v, status %q; want one, only the dropped count kept, and a quiet status", spawns(), atStart, line)
	}
	if f.uploaded.Load() != 1 || queueSize(t, dir) != 0 {
		t.Errorf("%d event(s) uploaded, %d bytes left; want the waiting event delivered by the login", f.uploaded.Load(), queueSize(t, dir))
	}
}

// TestLogin_NoEventLostAcrossTheReplacement: hooks record without a pause
// while the credentials are replaced and the backlog goes out. Every event
// arrives.
func TestLogin_NoEventLostAcrossTheReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows can refuse to open a file while it is being replaced (TestSave_ReplacesAtomically)")
	}
	f, dir := newFakeLogin(t, answer(401, ""), nil)
	stubFlusher(t, func() { flushAuditQueue() })
	const writers, extra = 4, 25
	var sent atomic.Int64
	after := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for left := extra; left > 0; {
				select {
				case <-after: // the login is done: a few more under the new one
					left--
				default:
				}
				sendRemoteAudit(lossEvent(int(sent.Add(1)), "BLOCK", ""), nil)
			}
		}()
	}
	f.token = func(poll int64) string {
		if poll < 20 {
			return `{"error":"authorization_pending"}`
		}
		return loginUser7
	}
	err := loginCommand(nil, nil)
	before := sent.Load()
	close(after)
	wg.Wait()
	// An uploader still holding the old token may have opened one more backoff.
	waitFor(t, 20*time.Second, "the queue to drain", func() bool { flushAuditQueue(); return queueSize(t, dir) == 0 })
	if err != nil || before < 20 {
		t.Fatalf("login: %v, with %d events recorded meanwhile; want at least 20", err, before)
	}
	if s := readAuditState(dir); f.uploaded.Load() != sent.Load() || s.Dropped != 0 || queueSize(t, dir) != 0 {
		t.Errorf("%d of %d events arrived, state %+v", f.uploaded.Load(), sent.Load(), s)
	}
}

func TestLogin_FailedSignInKeepsTheOldFile(t *testing.T) {
	for name, reply := range map[string]string{
		"cancelled":    `{"error":"access_denied"}`,
		"code expired": `{"error":"expired_token"}`,
		"never done":   `{"error":"authorization_pending"}`,
		"no token":     `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, dir := newFakeLogin(t, answer(401, ""), func(int64) string { return reply })
			before := readCredsFile(t)
			err := loginCommand(nil, nil)
			if err == nil || !strings.Contains(err.Error(), "stored sign-in was not changed") {
				t.Errorf("err = %v; want it to say the stored sign-in was not changed", err)
			}
			if readCredsFile(t) != before {
				t.Error("a sign-in that did not finish changed the file")
			}
			sendRemoteAudit(lossEvent(1, "BLOCK", ""), nil)
			if n := queuedForOtherAccounts(dir, auditAccountKey(remoteAuditCredentials())); len(queuedIDs(t, dir)) != 1 || n != 0 {
				t.Errorf("the next event was not queued under the same account")
			}
		})
	}
}

// TestLogin_AnotherAccountSaysWhatIsLost: the count is printed while the old
// file is still in place, and only undelivered events of the other account
// are in it.
func TestLogin_AnotherAccountSaysWhatIsLost(t *testing.T) {
	_, dir := newFakeLogin(t, answer(401, ""), func(int64) string {
		return `{"access_token":"tok-new","user":{"id":8,"email":"eight@example.com"}}`
	})
	for i := 0; i < 4; i++ {
		sendRemoteAudit(lossEvent(i, "BLOCK", ""), nil)
	}
	data, _ := os.ReadFile(dir + "/" + auditQueueFileName)
	first := int64(strings.IndexByte(string(data), '\n') + 1) // one of the 4 was delivered before
	if err := updateAuditState(dir, func(s *auditQueueState) { s.Cursor = first }); err != nil {
		t.Fatal(err)
	}
	next := &auth.Credentials{Server: remoteAuditCredentials().Server}
	next.User.ID = 8
	out := captureStdout(t, func() { warnStrandedEvents(next) })
	if remoteAuditCredentials().Token != "tok-a" || !strings.Contains(out, " 3 waiting event(s)") {
		t.Errorf("warning = %q; want 3 events", out)
	}
	out = captureStdout(t, func() {
		if err := loginCommand(nil, nil); err != nil {
			t.Errorf("login: %v", err)
		}
	})
	warned, done := strings.Index(out, " 3 waiting event(s)"), strings.Index(out, "Logged in as eight@example.com")
	if warned < 0 || done < warned {
		t.Errorf("want the 3 stranded events named before the sign-in is reported:\n%s", out)
	}
	if res := flushAuditQueue(); res.Sent != 0 || res.DeadLettered != 3 {
		t.Errorf("flush = %+v; want the 3 set aside, as the warning said", res)
	}
}

// TestLogin_AnotherServerNeedsALogout: a refused token is not a shorter way to
// move this machine's uploads. --server naming the stored server is no move.
func TestLogin_AnotherServerNeedsALogout(t *testing.T) {
	f, _ := newFakeLogin(t, answer(401, ""), func(int64) string { return loginUser7 })
	var contacted atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { contacted.Add(1) }))
	t.Cleanup(other.Close)
	login := func(server string) string {
		cmd := &cobra.Command{}
		cmd.Flags().StringVar(&loginServer, "server", loginServer, "")
		if err := cmd.Flags().Set("server", server); err != nil {
			t.Fatal(err)
		}
		return captureStderr(t, func() {
			if err := loginCommand(cmd, nil); err != nil {
				t.Errorf("login --server: %v", err)
			}
		})
	}
	before := readCredsFile(t)
	if errOut := login(other.URL); !strings.Contains(errOut, "Run 'agentshield logout' first") {
		t.Errorf("stderr = %q; want today's message", errOut)
	}
	if contacted.Load() != 0 || f.devCodes.Load() != 0 || readCredsFile(t) != before {
		t.Error("login --server <other> over a stored sign-in contacted a server or changed the file")
	}
	login(f.srv.URL + "/")
	if c := remoteAuditCredentials(); c == nil || c.Token != "tok-new" || c.Server != f.srv.URL {
		t.Error("login --server <the stored server> did not replace the refused sign-in")
	}
}

func TestStatus_SignInExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := func(claims string) string {
		return "h." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".s"
	}
	in := func(d time.Duration) string { return jwt(fmt.Sprintf(`{"sub":7,"exp":%d}`, now.Add(d).Unix())) }
	day := func(d time.Duration) string { return now.Add(d).Local().Format("2006-01-02") }
	const h = time.Hour
	for _, tc := range []struct{ name, token, want string }{
		{"30 days left", in(30 * 24 * h), ""},
		{"just over 7 days", in(7*24*h + time.Second), ""},
		{"7 days left", in(7 * 24 * h), "Sign-in expires on " + day(7*24*h)},
		{"one second left", in(time.Second), "Sign-in expires on " + day(time.Second)},
		{"now", in(0), "Sign-in expired on " + day(0)},
		{"yesterday", in(-24 * h), "Sign-in expired on " + day(-24*h)},
		{"no exp", jwt(`{"sub":7}`), ""},
		{"exp is text", jwt(`{"exp":"soon"}`), ""},
		{"exp out of range", jwt(`{"exp":1e300}`), ""},
		{"API token", "agl_0123456789", ""},
		{"not base64", "a.!!.c", ""},
		{"empty", "", ""},
	} {
		got := signInExpiryLine(&auth.Credentials{Token: tc.token}, now)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q; want %q", tc.name, got, tc.want)
		}
		if tc.token != "" && strings.Contains(got, tc.token) {
			t.Errorf("%s: the line prints the token", tc.name)
		}
	}
}
