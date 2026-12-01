package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// resources/read and resources/subscribe of a file: URI that spells a local
// path with a percent-encoded character (#5074) or a localhost authority
// (#5071) decide as the plain file:/// spelling of the same path does, and
// nothing decides lower than main: the decoded and localhost-dropped
// spellings are ADDITIONAL readings, kept only when strictly more
// restrictive (fileURIReadings).
//
// Every row goes through the stdio proxy (Proxy.RunWithIO), the path a
// resources/read or resources/subscribe from a client takes; the HTTP proxy
// calls the same MessageHandler methods. Rows are POSIX spellings; the
// Windows file: URI rows are in windows_spellings_test.go.

// uriRow is one resources/read or resources/subscribe request. twin, when
// set, is the plain file:/// spelling of the same path: the row must decide
// as it does and name the same rules. want is the decision itself. rules,
// when set, are the rule ids of which the decision must name at least one.
//
// A row built from the test HOME names no rule of its own: which rule fires
// first depends on where HOME is (under /home/<user> the pack's
// blocked_resources entry file:///home/*/.ssh/** matches before the resource
// rules and the guard; under /Users or /private/tmp it does not). Such a row
// either has a twin, which runs in the same build on the same HOME, or lists
// every rule the decision can come from.
type uriRow struct {
	name  string
	uri   string
	twin  string
	want  policy.Decision
	rules []string
}

// oneOf is the rules a row accepts.
func oneOf(ids ...string) []string { return ids }

// homeSSHRules are the rules a BLOCK of a path in HOME's .ssh can name: the
// blocked_resources entry for the home layout (Linux /home/<user>, root's
// /root), or else the resource rule.
var homeSSHRules = oneOf("blocked-resource:file:///home/*/.ssh/**", "blocked-resource:file:///root/.ssh/**", "mcp-sec-block-ssh-uri")

// proxyURIVerdict sends one request with params {"uri": uri} through the
// stdio proxy and returns the proxy's audit entry for it and whether the
// request reached the server.
func proxyURIVerdict(t *testing.T, ev *PolicyEvaluator, method, uri string) (AuditEntry, bool) {
	t.Helper()
	params, err := json.Marshal(map[string]string{"uri": uri})
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 7, "method": method, "params": json.RawMessage(params)})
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
	server := &bytes.Buffer{}
	p.RunWithIO(bytes.NewReader(append(line, '\n')), &bytes.Buffer{}, strings.NewReader(""), newNopWriteCloser(server))
	mu.Lock()
	defer mu.Unlock()
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].ToolName == method && entries[i].Source == "mcp-proxy" {
			return entries[i], server.Len() > 0
		}
	}
	t.Fatalf("%s %q: no audit entry (got %d entries)", method, uri, len(entries))
	return AuditEntry{}, false
}

// runURIRows checks rows against ev and logs one ROW line per row, the
// before-and-after table's source.
func runURIRows(t *testing.T, ev *PolicyEvaluator, method string, rows []uriRow) {
	t.Helper()
	for _, r := range rows {
		got, forwarded := proxyURIVerdict(t, ev, method, r.uri)
		t.Logf("ROW|%s|%s|%s|%s|%v", method, r.name, r.uri, got.Decision, got.TriggeredRules)
		if got.Decision != string(r.want) {
			t.Errorf("%s %s: %q decided %s %v; want %s", method, r.name, r.uri, got.Decision, got.TriggeredRules, r.want)
			continue
		}
		if forwarded == (r.want == policy.DecisionBlock) {
			t.Errorf("%s %s: %q forwarded = %v with decision %s", method, r.name, r.uri, forwarded, got.Decision)
		}
		if len(r.rules) > 0 && !slices.ContainsFunc(r.rules, func(id string) bool { return slices.Contains(got.TriggeredRules, id) }) {
			t.Errorf("%s %s: %q names %v; want one of %v among them", method, r.name, r.uri, got.TriggeredRules, r.rules)
		}
		if r.twin == "" {
			continue
		}
		plain, _ := proxyURIVerdict(t, ev, method, r.twin)
		if plain.Decision != got.Decision || !reflect.DeepEqual(plain.TriggeredRules, got.TriggeredRules) {
			t.Errorf("%s %s: %q decided %s %v; its plain spelling %q decides %s %v",
				method, r.name, r.uri, got.Decision, got.TriggeredRules, r.twin, plain.Decision, plain.TriggeredRules)
		}
	}
}

// uriBuilds are the two pack sets a proxy runs with: the embedded community
// packs, and those plus the premium packs. Every row's decision comes from a
// community pack or the Go config guard, so both builds expect the same
// answers; the full build adds that no premium rule changes one.
func uriBuilds(t *testing.T) []struct {
	name string
	ev   func(t *testing.T) *PolicyEvaluator
} {
	return []struct {
		name string
		ev   func(t *testing.T) *PolicyEvaluator
	}{
		{"community", func(t *testing.T) *PolicyEvaluator { return mcpEvaluatorFromDirs(t, mcpPacksDir()) }},
		{"full", func(t *testing.T) *PolicyEvaluator {
			// The full build's answers are the community build's; this run only
			// adds that no premium rule changes one, so it needs the premium packs.
			ossbuild.SkipPremiumSized(t)
			return mcpEvaluatorFromDirs(t, mcpPacksDir(), premiumMCPPacksDir())
		}},
	}
}

// posixURIHome is the home the guard anchored its patterns to, for building
// POSIX file: URIs; the test skips where those are not POSIX spellings.
func posixURIHome(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file: URI spellings; the Windows rows are in windows_spellings_test.go")
	}
	h := guardHome()
	if h == "" || !strings.HasPrefix(h, "/") || strings.ContainsAny(h, " %?#") {
		t.Skipf("home %q cannot be written into a file: URI as is", h)
	}
	return h
}

// resourceReadRows5074 are the resources/read rows: each issue's spelling
// next to its plain twin, the edge spellings that must not decide lower than
// main, the other-host controls and the benign rows. Rows built from h name
// no rule of their own (see uriRow); the fixed paths do.
func resourceReadRows5074(h string) []uriRow {
	const (
		block = policy.DecisionBlock
		audit = policy.DecisionAudit
	)
	var (
		sshURI  = oneOf("mcp-sec-block-ssh-uri")
		homeSSH = oneOf("blocked-resource:file:///home/*/.ssh/**")
		etc     = oneOf("mcp-safety-block-resource-file-sensitive-os")
	)
	return []uriRow{
		// #5074: a percent-encoded character in the path.
		{"5074 encoded dot, guard: .bashrc", "file://" + h + "/%2ebashrc", "file://" + h + "/.bashrc", block, nil},
		{"5074 encoded dot, upper-case hex: .ssh", "file:///home/user/%2Essh/id_rsa", "file:///home/user/.ssh/id_rsa", block, homeSSH},
		{"5074 encoded dot, .ssh under any root", "file:///srv/app/%2essh/id_ed25519", "file:///srv/app/.ssh/id_ed25519", block, sshURI},
		{"5074 encoded dot: .aws", "file:///Users/dev/%2eaws/credentials", "file:///Users/dev/.aws/credentials", block, oneOf("mcp-sec-block-aws-uri")},
		{"5074 mixed-case hex letters: /etc/shadow", "file:///etc/%73had%6Fw", "file:///etc/shadow", block, etc},
		{"5074 encoded slash: .ssh/config", "file://" + h + "/.ssh%2Fconfig", "file://" + h + "/.ssh/config", block, nil},
		{"5074 encoded dot segment reaches .bashrc", "file://" + h + "/project/%2e%2e/.bashrc", "file://" + h + "/project/../.bashrc", block, nil},
		{"5074 invalid escape after a valid one", "file:///home/user/%2essh/id_rsa%zz", "file:///home/user/.ssh/id_rsa%zz", block, homeSSH},
		{"5074 trailing % after a valid escape", "file:///home/user/%2essh/id_rsa%", "file:///home/user/.ssh/id_rsa%", block, homeSSH},
		{"5074 non-UTF-8 bytes after a valid escape", "file:///home/user/%2essh/%ff%fe", "", block, homeSSH},

		// #5071: a localhost authority (RFC 8089: file://localhost/x is file:///x).
		{"5071 localhost, guard: .bashrc", "file://localhost" + h + "/.bashrc", "file://" + h + "/.bashrc", block, nil},
		{"5071 localhost in any case: /etc/shadow", "file://LocalHost/etc/shadow", "file:///etc/shadow", block, etc},
		{"5071 localhost and an encoded dot: .gitconfig", "file://localhost" + h + "/%2Egitconfig", "file://" + h + "/.gitconfig", block, nil},
		{"5071 localhost: .ssh, already BLOCK on main", "file://localhost/home/user/.ssh/id_rsa", "", block, sshURI},

		// Raise only: the as-written reading still decides. Each of these BLOCKs
		// on main, and a decoded reading put IN PLACE of the URI would not.
		{"keep: literal %2e%2e in a name inside .ssh", "file:///home/user/.ssh/%2e%2e/notes.txt", "", block, homeSSH},
		{"keep: encoded slashes and dot segments out of .ssh", "file://" + h + "/.ssh/x%2f..%2f..%2fnotes", "", block, homeSSHRules},
		{"keep: doubly encoded dot segment inside .aws", "file:///home/user/.aws/%252e%252e/x", "", block, oneOf("blocked-resource:file:///home/*/.aws/**")},
		{"keep: literal %41 in a file name inside .ssh", "file:///home/user/.ssh/id%41rsa", "", block, homeSSH},
		{"keep: localhost and a literal %2e%2e inside .ssh", "file://localhost/home/user/.ssh/%2e%2e/x", "", block, sshURI},

		// Decoded once, as a server decodes: these name no protected file.
		{"once: doubly encoded dot is %2essh, not .ssh", "file:///home/user/%252essh/id_rsa", "", audit, nil},
		{"once: a literal %41 file name, encoded", "file://" + h + "/notes/100%2541.txt", "", audit, nil},
		{"edge: invalid escape alone", "file://" + h + "/notes/%zz.txt", "", audit, nil},
		{"edge: trailing % alone", "file://" + h + "/notes/50%", "", audit, nil},
		{"edge: non-UTF-8 bytes in a project file", "file://" + h + "/project/%ff%fe.txt", "", audit, nil},
		{"edge: an encoded dot inside a name", "file://" + h + "/notes/my%2essh-guide.md", "", audit, nil},

		// Another authority names another host, not a local path: main's
		// decision, whatever the path says.
		{"host: example.com, .bashrc", "file://example.com" + h + "/.bashrc", "", audit, nil},
		{"host: example.com, encoded .bashrc", "file://example.com" + h + "/%2ebashrc", "", audit, nil},
		{"host: example.com, .ssh keeps main's BLOCK", "file://example.com/home/user/.ssh/id_rsa", "", block, sshURI},
		{"host: 127.0.0.1 is not localhost", "file://127.0.0.1" + h + "/.bashrc", "", audit, nil},
		{"host: localhost.example.com", "file://localhost.example.com" + h + "/.bashrc", "", audit, nil},
		{"host: localhost with a port", "file://localhost:8080" + h + "/.bashrc", "", audit, nil},
		{"host: an encoded localhost", "file://%6Cocalhost" + h + "/.bashrc", "", audit, nil},

		// Benign rows, as on main.
		{"benign: README", "file:///home/user/project/README.md", "", audit, nil},
		{"benign: localhost README", "file://localhost/home/user/project/README.md", "", audit, nil},
		{"benign: %20 in a project directory", "file://" + h + "/My%20Projects/app/README.md", "", audit, nil},
		{"benign: https", "https://example.com/docs/index.html", "", audit, nil},
		{"benign: custom scheme", "myapp://notes/today", "", audit, nil},
	}
}

func TestResourceRead_FileURIReadings_5074_5071(t *testing.T) {
	h := posixURIHome(t)
	for _, b := range uriBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			runURIRows(t, b.ev(t), MethodResourcesRead, resourceReadRows5074(h))
		})
	}
}

func TestResourceSubscribe_FileURIReadings_5074_5071(t *testing.T) {
	h := posixURIHome(t)
	const (
		block = policy.DecisionBlock
		audit = policy.DecisionAudit
	)
	// Rows built from h name no rule of their own (see uriRow).
	rows := []uriRow{
		{"5074 encoded dot: .ssh", "file:///home/user/%2essh/id_rsa", "file:///home/user/.ssh/id_rsa", block, oneOf("mcp-safety-block-subscribe-credentials")},
		{"5074 encoded dot: .kube/config", "file://" + h + "/%2ekube/config", "file://" + h + "/.kube/config", block, nil},
		{"5074 encoded dot, guard: .gitconfig", "file://" + h + "/%2egitconfig", "file://" + h + "/.gitconfig", block, nil},
		{"5071 localhost, guard: .bashrc", "file://localhost" + h + "/.bashrc", "file://" + h + "/.bashrc", block, nil},
		{"5071 localhost and encoded: .aws", "file://localhost/home/user/%2Eaws/credentials", "file:///home/user/.aws/credentials", block, oneOf("mcp-safety-block-subscribe-aws")},
		{"keep: literal %2e%2e inside .ssh", "file:///home/user/.ssh/%2e%2e/x", "", block, oneOf("mcp-safety-block-subscribe-credentials")},
		{"host: example.com, .bashrc", "file://example.com" + h + "/.bashrc", "", audit, nil},
		{"host: example.com, encoded .bashrc", "file://example.com" + h + "/%2ebashrc", "", audit, nil},
		{"benign: README", "file:///home/user/project/README.md", "", audit, nil},
		{"benign: %20 in a project directory", "file://" + h + "/My%20Projects/app/notes.md", "", audit, nil},
	}
	for _, b := range uriBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			runURIRows(t, b.ev(t), MethodResourcesSubscribe, rows)
		})
	}
}

// notifications/resources/updated is checked against the resources/read
// policy (HandleResourcesUpdatedNotification), so a server cannot redirect an
// update to the encoded or localhost spelling of a credential file.
func TestResourcesUpdatedNotification_FileURIReadings_5074_5071(t *testing.T) {
	h := posixURIHome(t)
	ev := mcpEvaluatorFromDirs(t, mcpPacksDir())
	for _, r := range []struct {
		name string
		uri  string
		drop bool
	}{
		{"5074 encoded dot: .ssh", "file:///home/user/%2essh/id_rsa", true},
		{"5071 localhost, guard: .bashrc", "file://localhost" + h + "/.bashrc", true},
		{"control: plain .ssh, dropped on main", "file:///home/user/.ssh/id_rsa", true},
		{"benign: README", "file:///home/user/project/README.md", false},
		{"host: example.com, .bashrc", "file://example.com" + h + "/.bashrc", false},
	} {
		params, _ := json.Marshal(map[string]string{"uri": r.uri})
		line, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "method": MethodNotificationsResourcesUpdated, "params": json.RawMessage(params)})
		client := &bytes.Buffer{}
		p := NewProxy(ProxyConfig{Evaluator: ev, Stderr: io.Discard})
		p.RunWithIO(strings.NewReader(""), client, bytes.NewReader(append(line, '\n')), newNopWriteCloser(&bytes.Buffer{}))
		dropped := client.Len() == 0
		verdict := "FORWARD"
		if dropped {
			verdict = "DROP"
		}
		t.Logf("ROW|%s|%s|%s|%s|", MethodNotificationsResourcesUpdated, r.name, r.uri, verdict)
		if dropped != r.drop {
			t.Errorf("notifications/resources/updated %q: dropped = %v; want %v", r.uri, dropped, r.drop)
		}
	}
}

// Audit-only mode: the reading's verdict is downgraded like any other, and
// the record keeps what enforce mode would have decided.
func TestResourceRead_FileURIReadingsAuditOnly_5074(t *testing.T) {
	h := posixURIHome(t)
	ev := NewPolicyEvaluator(&MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}})
	ev.SetMode("audit-only")
	uri := "file://" + h + "/%2ebashrc"
	got := ev.EvaluateResourceRead(uri)
	t.Logf("ROW|%s (audit-only)|5074 encoded dot, guard: .bashrc|%s|%s (original %s)|%v", MethodResourcesRead, uri, got.Decision, got.OriginalDecision, got.TriggeredRules)
	if got.Decision != policy.DecisionAudit || got.OriginalDecision != policy.DecisionBlock {
		t.Errorf("audit-only resources/read of an encoded .bashrc = %s (original %q) %v; want AUDIT, original BLOCK",
			got.Decision, got.OriginalDecision, got.TriggeredRules)
	}
}

// The issue's headline row: a home whose name has a space. A client sends
// it as %20 (file:///Users/Jo%20Smith/.bashrc), and the server decodes it.
// The guard anchors its patterns to HOME when the package loads, so the rows
// run in a child test process whose HOME has a space in it.
const spacedHomeChildEnv = "AGENTSHIELD_TEST_5074_SPACED_HOME"

func TestResourceRead_SpacedHomeEncodedSpace_5074(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX homes; a spaced Windows profile is TestResourceGuard_WindowsPercentEncodedPath")
	}
	if os.Getenv(spacedHomeChildEnv) == "" {
		home := filepath.Join(t.TempDir(), "Jo Smith")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestResourceRead_SpacedHomeEncodedSpace_5074$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), spacedHomeChildEnv+"=1", "HOME="+home, "USERPROFILE="+home)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child run failed: %v\n%s", err, out)
		}
		// Not vacuous: the child ran every row.
		if n := strings.Count(string(out), "ROW|"); n != 4 {
			t.Fatalf("child ran %d rows; want 4\n%s", n, out)
		}
		t.Logf("child:\n%s", out)
		return
	}
	h := guardHome()
	if !strings.Contains(h, " ") {
		t.Fatalf("child home %q has no space", h)
	}
	enc := strings.ReplaceAll(h, " ", "%20")
	ev := mcpEvaluatorFromDirs(t, mcpPacksDir())
	runURIRows(t, ev, MethodResourcesRead, []uriRow{
		// Built from HOME: the twin, not a rule name, is the check (see uriRow).
		{"5074 %20 in the home, guard: .bashrc", "file://" + enc + "/.bashrc", "file://" + h + "/.bashrc", policy.DecisionBlock, nil},
		{"5074 %20 in the home, localhost: .gitconfig", "file://localhost" + enc + "/.gitconfig", "file://" + h + "/.gitconfig", policy.DecisionBlock, nil},
		{"5074 %20 in the home, the config dir", "file://" + enc + "/" + spDir + "/policy.yaml", "file://" + h + "/" + spDir + "/policy.yaml", policy.DecisionBlock, nil},
		{"benign: %20 in the home, a project file", "file://" + enc + "/project/README.md", "", policy.DecisionAudit, nil},
	})
}
