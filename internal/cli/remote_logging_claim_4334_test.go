package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// #4334: nothing reads remote_logging, so scan says that to an administrator
// who set it. The line is not a check: it does not change the count.
func TestTamperSection_RemoteLoggingHasNoEffect_4334(t *testing.T) {
	const want = "remote_logging:        no effect"
	cfg := tamperTestConfig(t, true)
	out, _, total := captureTamperSection(t, cfg)
	if strings.Contains(out, want) {
		t.Errorf("the line shows with no remote_logging set:\n%s", out)
	}

	managed := filepath.Join(cfg.ConfigDir, "managed.json")
	body := `{"managed": true, "remote_logging": {"webhook": {"url": "https://siem.example.invalid/ingest"}}}`
	if err := os.WriteFile(managed, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, withRemote := captureTamperSection(t, cfg)
	if !strings.Contains(out, want) {
		t.Errorf("the line is missing with remote_logging set:\n%s", out)
	}
	if withRemote != total {
		t.Errorf("%d checks with remote_logging, %d without: the line must not count", withRemote, total)
	}
}

// The README's managed.json example offers only settings the product acts on.
// It offered remote_logging for months with no reader (#4334). A setting added
// to the example needs a line here that names what reads it.
func TestReadmeManagedExample_4334(t *testing.T) {
	if !ossbuild.PremiumPacksPresent() {
		t.Skip("the public repository has its own README, without the managed-mode section")
	}
	readers := map[string]string{
		"managed":         "enterprise.LoadManagedConfig",
		"organization_id": "agentshield scan and status",
		"fail_closed":     "failSafeVerdict",
		"watchdog":        "enterprise.RunWatchdog",
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(readme), "\n## Enterprise Tamper Protection\n")
	if !ok {
		t.Fatal("README has no Enterprise Tamper Protection section")
	}
	_, block, ok := strings.Cut(section, "```json\n")
	if !ok {
		t.Fatal("the section has no JSON example")
	}
	block, _, _ = strings.Cut(block, "```")
	var example map[string]any
	if err := json.Unmarshal([]byte(block), &example); err != nil {
		t.Fatalf("the example is not JSON: %v", err)
	}
	if len(example) == 0 {
		t.Fatal("the example is empty")
	}
	for key := range example {
		if readers[key] == "" {
			t.Errorf("the example offers %q, and no reader of it is named here", key)
		}
	}
}
