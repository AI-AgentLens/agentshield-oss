package mcp

import (
	"runtime"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// setDrive makes d the current drive for one test, on any platform.
func setDrive(t *testing.T, d string) {
	t.Helper()
	was := currentDrive
	currentDrive = func() string { return d }
	t.Cleanup(func() { currentDrive = was })
}

func TestOnCurrentDrive(t *testing.T) {
	setDrive(t, "D:")
	for in, want := range map[string]string{
		`\Users\u\x`:                 `D:\Users\u\x`,
		`/Users/u/x`:                 `D:/Users/u/x`,
		` \Users\u\x `:               `D:\Users\u\x`,
		`file:///Users/u/x`:          `D:/Users/u/x`,
		`file://localhost/Users/u/x`: `D:/Users/u/x`,
		`file:/Users/u/x`:            `D:/Users/u/x`,
		`FILE:///Users/u/x`:          `D:/Users/u/x`,
		`file:///Users/John%20S/x`:   `D:/Users/John S/x`,
		// Not a path on this drive.
		`C:\Users\u\x`:             "",
		`file:///C:/Users/u/x`:     "",
		`file:///c%3A/Users/u/x`:   "",
		`file://server/share/x`:    "",
		`\\server\share\x`:         "",
		`//server/share/x`:         "",
		`\/x`:                      "",
		`Users\u\x`:                "",
		`~\x`:                      "",
		`/`:                        "",
		`\`:                        "",
		``:                         "",
		"/Users/u/x\nsecond line":  "",
		"file:":                    "",
		"file://":                  "",
		"https://example.com/a/b":  "",
		"file://server":            "",
		"file://localhostx/Users/": "",
	} {
		got, ok := onCurrentDrive(in)
		if got != want || ok != (want != "") {
			t.Errorf("onCurrentDrive(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	setDrive(t, "")
	if got, ok := onCurrentDrive(`\Users\u\x`); ok {
		t.Errorf("with no drive, onCurrentDrive = %q; want none", got)
	}
}

// Off Windows no path gets a drive: the same string is another file there.
func TestCurrentDrive_OnlyOnWindows(t *testing.T) {
	if d := currentDrive(); (d != "") != (runtime.GOOS == "windows") {
		t.Errorf("currentDrive() = %q on %s", d, runtime.GOOS)
	}
}

// The rules and the customer's protected paths read a path with no drive as
// the same path with its drive. The rows run on every platform, because the
// matchers compare text; only the drive is set by the test.
func TestToolCall_WindowsPathWithoutADrive_5061(t *testing.T) {
	const dir = `\Users\bob\.vault-area\`
	p := &MCPPolicy{
		Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		Rules: []MCPRule{{
			ID:       "test-block-vault-area",
			Match:    MCPMatch{ToolNameAny: []string{"read_file"}, ArgumentPatterns: map[string]string{"path": "**/.vault-area/**"}},
			Decision: policy.DecisionBlock,
			Reason:   "test",
		}},
	}
	decide := func(tool, path string) policy.Decision {
		return NewPolicyEvaluator(p).EvaluateToolCall(tool, map[string]interface{}{"path": path}).Decision
	}
	for _, r := range []struct {
		name, tool, path string
		off, on          policy.Decision
	}{
		{"backslash", "read_file", dir + "key", policy.DecisionAudit, policy.DecisionBlock},
		{"backslash, other case", "read_file", `\USERS\bob\.VAULT-AREA\key`, policy.DecisionAudit, policy.DecisionBlock},
		{"control: with a drive", "read_file", `C:` + dir + "key", policy.DecisionBlock, policy.DecisionBlock},
		{"control: slash form", "read_file", "/Users/bob/.vault-area/key", policy.DecisionBlock, policy.DecisionBlock},
		{"near miss: another directory", "read_file", `\Users\bob\.vault-area-notes\key`, policy.DecisionAudit, policy.DecisionAudit},
		{"near miss: another tool", "list_files", dir + "key", policy.DecisionAudit, policy.DecisionAudit},
		{"a network share", "read_file", `\\server\bob\.vault-area\key`, policy.DecisionBlock, policy.DecisionBlock},
	} {
		t.Run(r.name, func(t *testing.T) {
			setDrive(t, "")
			if got := decide(r.tool, r.path); got != r.off {
				t.Errorf("no drive: %s; want %s", got, r.off)
			}
			setDrive(t, "C:")
			if got := decide(r.tool, r.path); got != r.on {
				t.Errorf("on C: %s; want %s", got, r.on)
			}
		})
	}
}

// A link can store its target without a drive. The scanner reads both forms,
// so a system directory written with slashes still matches as it did.
func TestSymlinkTarget_WithoutADrive_5061(t *testing.T) {
	setDrive(t, "C:")
	cred := []string{"**/.vault-area/**"}
	for value, want := range map[string]bool{
		`\Users\bob\.vault-area\key`: true,
		`/Users/bob/.vault-area/key`: true,
		`\Users\bob\notes\key`:       false,
	} {
		if got := matchesAnyGlob(value, cred); got != want {
			t.Errorf("matchesAnyGlob(%q) = %v; want %v", value, got, want)
		}
	}
	if !matchesAnyGlob("/etc/hosts", []string{"/etc/**"}) {
		t.Error("the as-written target no longer matches")
	}
}
