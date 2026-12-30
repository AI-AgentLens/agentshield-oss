package dryrun

import (
	"runtime"
	"testing"
)

// TestRun_TextsNearAndPastTheNestingBound (#4788): a text eval gets is
// returned whether or not it is past the nesting bound; past it the run stops
// there, and the caller blocks. The run prints a text with statements of its
// own added, which can make it deeper than the bound when the text is not:
// such a text is still run.
func TestRun_TextsNearAndPastTheNestingBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows")
	}
	for _, c := range []struct{ name, level string }{
		{"command substitution", `s="\$(echo $s)"`},
		{"pipeline in a substitution", `s="\$(echo b | $s)"`},
		{"subshell", `s="( $s )"`},
		{"pipeline in a subshell", `s="( echo b | $s )"`},
		{"pipeline in a block", `s="{ echo b | $s; }"`},
	} {
		for _, d := range []struct{ levels, stop string }{{"60", ""}, {"80", whyNesting}} {
			r := Run(`s="echo a"; for i in {1..`+d.levels+`}; do `+c.level+`; done; eval "$s"`, "/tmp")
			if len(r.Texts) == 0 || r.Stop != d.stop {
				t.Errorf("%s, %s levels: stop %q, %d texts; want stop %q and the text", c.name, d.levels, r.Stop, len(r.Texts), d.stop)
			}
		}
	}
}
