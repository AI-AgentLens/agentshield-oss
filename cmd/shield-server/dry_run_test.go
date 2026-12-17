package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/config"
)

// The dry-run reading layer (#3798) on the agentless service: on by default,
// with the same dry_run note the hook writes, and off with the same
// agentshield.yaml switch the hook reads (cfg.Analyzer.DryRun).
func TestEvaluateShell_DryRunLayer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364); shield-server ships for Linux")
	}
	cmd := "echo '" + "r" + "m -rf /" + "' | $SHELL"

	ts := httptest.NewServer(sharedServer.Handler())
	defer ts.Close()
	code, resp := postEval(t, ts, evaluateRequest{Command: cmd})
	if code != http.StatusOK || resp.Decision != "BLOCK" {
		t.Fatalf("default: status %d decision %s rules %v; want BLOCK", code, resp.Decision, resp.Rules)
	}
	noted := false
	for _, n := range resp.Notes {
		noted = noted || (n.Kind == "dry_run" && n.Detail == "stdin reached a shell named by $SHELL")
	}
	if !noted {
		t.Errorf("default: no dry_run note in %v", resp.Notes)
	}

	// The kill switch, in this process's test HOME for one server.
	dir := filepath.Join(os.Getenv("HOME"), config.DefaultConfigDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, config.DefaultConfigFile)
	if _, err := os.Stat(file); err == nil {
		t.Fatalf("%s exists: the test would overwrite another test's config", file)
	}
	if err := os.WriteFile(file, []byte("analyzer:\n  dry_run: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Options{Version: "test", LogPath: filepath.Join(t.TempDir(), "audit.jsonl")})
	_ = os.Remove(file)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	off := httptest.NewServer(srv.Handler())
	defer off.Close()
	code, resp = postEval(t, off, evaluateRequest{Command: cmd})
	if code != http.StatusOK || resp.Decision == "BLOCK" {
		t.Errorf("dry_run: false: status %d decision %s rules %v; want the as-written decision", code, resp.Decision, resp.Rules)
	}
}
