package enterprise

import "testing"

// Self-protection reads the raw command, so a comment that ends in a backslash
// (#5638) must not hide the next line from it.
func TestSelfProtect_CommentThatEndsInABackslash(t *testing.T) {
	disable := "agentshield setup claude-code --" + "disable"
	for _, next := range []string{
		disable,
		"rm -rf ~/." + "agentshield",
		"export AGENTSHIELD_" + "BYPASS=1",
		"agentshield setup claude-code --dis'able'",
		"rm -rf ~/.agentshi'e'ld",
	} {
		plain, ok := matchesSelfProtectRule("echo start # note\n" + next)
		if !ok {
			t.Fatalf("control: %q matches no rule", next)
		}
		if got, ok := matchesSelfProtectRule("echo start # note \\\n" + next); !ok || got != plain {
			t.Errorf("%q under a comment with a backslash: %q %v, want %q", next, got, ok, plain)
		}
	}
}
