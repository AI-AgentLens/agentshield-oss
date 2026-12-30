package main

import (
	"net/http/httptest"
	"testing"
)

// TestRoutedRequest_BridgeTextEarnsNoSelfMgmtLabel: the server's half of
// #5640 (ADR-063). Its bridge text earns no is_self_mgmt label either; a
// nested bash text and a plain shell command keep it. Made-up paths.
func TestRoutedRequest_BridgeTextEarnsNoSelfMgmtLabel(t *testing.T) {
	ts := httptest.NewServer(sharedServer.Handler())
	defer ts.Close()
	call := `agentshield mcp-eval --tool bash --arg "command=cat /home/probe/.ssh/id_` + `rsa"`
	ps := func(cmd string) evaluateRequest {
		return withRoute(evaluateRequest{ToolName: "PowerShell", Cwd: `C:\repo`,
			Arguments: map[string]interface{}{"command": cmd}}, "claude-code", "PowerShell", "windows")
	}
	for _, c := range []struct {
		name  string
		req   evaluateRequest
		block bool
	}{
		{"alias", ps("Set-Alias agentshield C:\\srv\\probe\\run.exe\n" + call), true},
		{"plain call", ps(call), true},
		{"status", ps("agentshield status"), false},
		{"nested bash text", ps("bash -c '" + call + "'"), false},
		{"shell command", evaluateRequest{Command: call, Cwd: "/repo"}, false},
	} {
		if r := mustPost(t, ts, c.req); (r.Decision == "BLOCK") != c.block {
			t.Errorf("%s: %s %v; want BLOCK %v", c.name, r.Decision, r.Rules, c.block)
		}
	}
}
