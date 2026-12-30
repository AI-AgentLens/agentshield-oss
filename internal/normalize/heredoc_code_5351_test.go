package normalize

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The new reading only adds: for every text with a marker, the tokenizer's
// paths, main's reading, are a prefix of the normalized list.
func TestHeredocReadingOnlyAdds_5351(t *testing.T) {
	key := "~/." + "ssh/zz" + "file"
	m := "<" + "<"
	home, _ := os.UserHomeDir()
	for _, cmd := range []string{
		"cat " + m + "< x; cp " + key + " /tmp/zzx",
		"cp /a/b /c/d " + m + "EOF\n" + key + "\nEOF\ncat /e/f",
		"cat " + m + "EOF > /tmp/out; cat " + key + "\nbody /x/y\nEOF\necho /z/w",
		"echo a " + m + "b; cat " + key,
		"cat " + m + "'EOF' | tee /tmp/a\n/b/c\nEOF",
		"grep -e x " + m + "< y; " + key,
		"x " + m + "\"un balanced",
	} {
		args := strings.Fields(cmd)
		mainPaths, _ := fallbackExtract(args, "/tmp", home, false, nil)
		got := NormalizeCommand(cmd, "/tmp").Paths
		if len(got) < len(mainPaths) || !slices.Equal(got[:len(mainPaths)], mainPaths) {
			t.Errorf("%q: paths %q do not start with main's %q", cmd, got, mainPaths)
		}
	}
}
