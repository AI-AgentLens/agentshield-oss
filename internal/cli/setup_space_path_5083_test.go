package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestSetup_RefusesASpacedPathOnWindows (#5083): the hook text cannot start
// from a path with a space on Windows, so setup says so and writes nothing.
func TestSetup_RefusesASpacedPathOnWindows(t *testing.T) {
	setups := map[string]struct {
		run    func(*cobra.Command, []string) error
		refuse bool
	}{
		"codex":       {setupCodexCommand, true},
		"gemini-cli":  {setupGeminiCLICommand, true},
		"copilot-cli": {setupCopilotCLICommand, false}, // PowerShell form: the path is quoted (#5067)
		"claude-code": {setupClaudeCodeCommand, false}, // exec form: the path is one argument
	}
	for name, s := range setups {
		for _, row := range []struct {
			os, dir string
			refuse  bool
		}{
			{"windows", "John Smith", s.refuse},
			{"windows", "JohnSmith", false},
			{"linux", "John Smith", false}, // unchanged: no installer puts it there
		} {
			t.Run(name+"/"+row.os+"/"+row.dir, func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)
				t.Setenv("CODEX_HOME", "")
				t.Setenv("COPILOT_HOME", "")
				bin := filepath.Join(t.TempDir(), row.dir, exeName("agentshield"))
				if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
				prevC, prevOS := agentShieldPathCandidates, setupGOOS
				agentShieldPathCandidates, setupGOOS = []string{bin}, row.os
				t.Cleanup(func() { agentShieldPathCandidates, setupGOOS = prevC, prevOS })

				err := s.run(&cobra.Command{}, nil)
				wrote := hookFilesUnder(t, home)
				if !row.refuse {
					if err != nil || len(wrote) == 0 {
						t.Fatalf("setup should install here: err %v, hook files %v", err, wrote)
					}
					return
				}
				if err == nil {
					t.Fatal("setup reported success for a hook that cannot start")
				}
				for _, want := range []string{bin, "contains a space", `C:\AgentShield`, "agentshield setup " + name} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the message does not say %q:\n%v", want, err)
					}
				}
				if len(wrote) != 0 {
					t.Errorf("setup refused but wrote %v", wrote)
				}
			})
		}
	}
}

// hookFilesUnder lists the files below home that name an AgentShield hook.
func hookFilesUnder(t *testing.T, home string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err == nil && strings.Contains(string(data), "agentshield") && strings.Contains(string(data), "hook") {
			out = append(out, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
