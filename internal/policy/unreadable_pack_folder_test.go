package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A folder of packs that cannot be read loses its rules and data labels like a
// pack file that does not parse, so it is reported the same way (#4809). It
// was skipped without a word.
func TestLoadPacks_UnreadableFolderIsReported_4809(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user cannot read, made with file modes")
	}
	const pack = "name: p\nversion: 1.0.0\nrules: []\n"
	for _, c := range []struct {
		name, folder string
		mode         os.FileMode
		wantFailed   int
	}{
		{"unreadable", "regex", 0o000, 1},
		{"readable", "regex", 0o755, 0},
		{"disabled and unreadable", "_regex", 0o000, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			folder := filepath.Join(dir, c.folder)
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{filepath.Join(folder, "a.yaml"), filepath.Join(dir, "z.yaml")} {
				if err := os.WriteFile(f, []byte(pack), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(folder, c.mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(folder, 0o755) })

			_, infos, err := LoadPacks(dir, &Policy{})
			if err != nil {
				t.Fatalf("LoadPacks: %v; want the other packs loaded", err)
			}
			failed := FailedPacks(infos)
			if len(failed) != c.wantFailed {
				t.Fatalf("%d failed packs %v; want %d", len(failed), failed, c.wantFailed)
			}
			if c.wantFailed == 1 && (failed[0].Path != folder || !failed[0].Enabled) {
				t.Errorf("the failure is %+v; want the folder %q, enabled", failed[0], folder)
			}
			if last := infos[len(infos)-1]; last.Path != filepath.Join(dir, "z.yaml") || last.LoadError != nil {
				t.Errorf("the pack after the folder did not load: %+v", last)
			}
		})
	}
}
