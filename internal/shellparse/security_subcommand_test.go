package shellparse

import "testing"

// macOS `security` is read with a subcommand, so a structural rule can tell
// find-generic-password (prints an item) from add- and delete- (which share
// option letters with it). A path-spelled program (/usr/bin/security) gets its
// subcommand in the program-path reading, as the other subcommand tools do;
// the rule's own rows cover that spelling through the engine.
func TestSecurityToolIsReadWithASubcommand(t *testing.T) {
	if !IsSubcommandTool("security") {
		t.Fatal("security is not a subcommand tool")
	}
	for _, tc := range []struct{ cmd, sub string }{
		{`security find-generic-password -s "svc" -w`, "find-generic-password"},
		{`security delete-generic-password -s svc`, "delete-generic-password"},
		{`security dump-keychain`, "dump-keychain"},
	} {
		p := Parse(tc.cmd, 0)
		if len(p.Segments) != 1 {
			t.Fatalf("%q: %d segments, want 1", tc.cmd, len(p.Segments))
		}
		seg := p.Segments[0]
		if seg.SubCommand != tc.sub {
			t.Errorf("%q: subcommand %q, want %q", tc.cmd, seg.SubCommand, tc.sub)
		}
		for _, a := range seg.Args {
			if a == tc.sub {
				t.Errorf("%q: the verb is still among the arguments %v", tc.cmd, seg.Args)
			}
		}
	}
}
