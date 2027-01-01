package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestPackDisable_RefusedOnAManagedHost (#5698): a managed host keeps its rule
// packs, as it keeps its rules (TestRule_ManagedMode_RefusesDisable). Enabling
// a pack only adds rules and stays allowed.
func TestPackDisable_RefusedOnAManagedHost(t *testing.T) {
	for _, managed := range []bool{true, false} {
		home := withFakeHomeForRule(t)
		packs := filepath.Join(home, ".agentshield", "packs")
		if err := os.MkdirAll(packs, 0o700); err != nil {
			t.Fatal(err)
		}
		on, off := filepath.Join(packs, "zq.yaml"), filepath.Join(packs, "_zq.yaml")
		if err := os.WriteFile(on, []byte("name: zq\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if managed {
			if err := os.WriteFile(filepath.Join(home, ".agentshield", "managed.json"), []byte(`{"managed": true}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		err := packDisable(nil, []string{"zq"})
		if (err != nil) != managed {
			t.Errorf("managed %v: pack disable returned %v", managed, err)
		}
		if _, serr := os.Stat(on); (serr == nil) != managed {
			t.Errorf("managed %v: the pack file is still loaded: %v", managed, serr == nil)
		}

		if managed {
			if err := os.Rename(on, off); err != nil {
				t.Fatal(err)
			}
		}
		if err := packEnable(nil, []string{"zq"}); err != nil {
			t.Errorf("managed %v: pack enable returned %v", managed, err)
		}
	}
}

// TestPack_ANameIsNotAPath (#5698): `pack enable /../zq` moved zq.yaml out of
// the packs folder, which switches the pack off, on a managed host too.
func TestPack_ANameIsNotAPath(t *testing.T) {
	home := withFakeHomeForRule(t)
	dir := filepath.Join(home, ".agentshield")
	packs := filepath.Join(dir, "packs")
	if err := os.MkdirAll(packs, 0o700); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(packs, "zq.yaml"), filepath.Join(dir, "policy.yaml")}
	for _, f := range files {
		if err := os.WriteFile(f, []byte("name: zq\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	names := []string{"/../zq", "../packs/zq", "/../../policy", "../policy", `\..\zq`, "sub/zq", "C:zq", ""}
	for _, name := range names {
		for verb, run := range map[string]func(*cobra.Command, []string) error{
			"enable": packEnable, "disable": packDisable, "show": packShow,
		} {
			if err := run(nil, []string{name}); err == nil || !strings.Contains(err.Error(), "is not a pack name") {
				t.Errorf("pack %s %q returned %v", verb, name, err)
			}
		}
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s was moved", filepath.Base(f))
		}
	}
}

// TestPackEnable_KeepsTheLoadedCopy: with zq.yaml and _zq.yaml side by side,
// enable must not put the disabled one in the place of the one that is loaded.
func TestPackEnable_KeepsTheLoadedCopy(t *testing.T) {
	packs := filepath.Join(withFakeHomeForRule(t), ".agentshield", "packs")
	if err := os.MkdirAll(packs, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"zq.yaml": "loaded", "_zq.yaml": "disabled"} {
		if err := os.WriteFile(filepath.Join(packs, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := packEnable(nil, []string{"zq"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(packs, "zq.yaml")); string(got) != "loaded" {
		t.Errorf("zq.yaml now holds the %s copy", got)
	}
}
