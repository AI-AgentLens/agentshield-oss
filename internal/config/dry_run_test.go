package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// analyzer.dry_run in agentshield.yaml is the dry-run layer's kill switch
// (#3798). It is on by default, off only for a YAML false, and read whatever
// rung the mode came from.
func TestConfig_DryRunSwitch(t *testing.T) {
	for _, tc := range []struct {
		name, file, modeFlag string
		want                 bool
		wantMode             string
	}{
		{"no file", "", "", true, ModeEnforce},
		{"no analyzer block", "mode: audit-only\n", "", true, ModeAuditOnly},
		{"off", "analyzer:\n  dry_run: false\n", "", false, ModeEnforce},
		{"on", "analyzer:\n  dry_run: true\n", "", true, ModeEnforce},
		{"off beside a mode", "mode: audit-only\nanalyzer:\n  dry_run: false\n", "", false, ModeAuditOnly},
		{"off with the mode from the flag", "analyzer:\n  dry_run: false\n", "enforce", false, ModeEnforce},
		// A typo keeps the layer on and does not cost the file its mode.
		{"not a boolean", "mode: audit-only\nanalyzer:\n  dry_run: \"no\"\n", "", true, ModeAuditOnly},
		{"a number", "mode: audit-only\nanalyzer:\n  dry_run: 0\n", "", true, ModeAuditOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			testhome.Set(t, home)
			if tc.file != "" {
				dir := filepath.Join(home, DefaultConfigDir)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, DefaultConfigFile), []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := Load("", "", tc.modeFlag)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Analyzer.DryRun != tc.want || cfg.Mode != tc.wantMode {
				t.Errorf("dry_run %v mode %q; want %v %q", cfg.Analyzer.DryRun, cfg.Mode, tc.want, tc.wantMode)
			}
		})
	}
}

func TestDefaultAnalyzerConfig_DryRunOn(t *testing.T) {
	if !DefaultAnalyzerConfig().DryRun {
		t.Error("the dry-run layer is off by default; Gary's call (2026-12-12) is on")
	}
}
