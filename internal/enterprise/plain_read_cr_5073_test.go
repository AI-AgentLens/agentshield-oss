package enterprise

import (
	"testing"
)

// #5073 on the managed shell hook's copy of the plain-read pattern
// (sp-block-config-touch's exclusion, and IsPlainConfigRead, the path layer's
// test). PowerShell reads a lone carriage return as a statement separator, so
// a read word, a CR and a write of the managed configuration is two
// statements there, and no plain read. The decision on the issue's rows is
// the same as their controls': the statement alone, or joined by `;`. Attack
// strings are assembled at runtime: the hook reads test sources as commands.
func TestSelfProtect_ConfigTouch_CarriageReturnEndsTheRead_5073(t *testing.T) {
	cr := "\r"
	cfg := "~/.agent" + "shield/policy.yaml"
	envCfg := "$env:USERPROFILE/.agent" + "shield/policy.yaml"
	for _, stmt := range []string{
		"sed -i 's/BLOCK/AUDIT/' " + cfg,
		"truncate -s 0 " + cfg,
		"Set-Content -Path " + envCfg + " -Value x",
	} {
		for _, read := range []string{"cat x", "ls -la x", "echo hi", "diff a b", "sudo cat x"} {
			for _, sep := range []string{cr, " " + cr, "; ", "\n"} {
				cmd := read + sep + stmt
				if blocked, msg := selfProtectVerdict(t, cmd); !blocked {
					t.Errorf("not blocked on a managed host: %q", cmd)
				} else if msg != ConfigTouchBlockMsg {
					t.Errorf("%q: %s; want the config-touch BLOCK, as the semicolon spelling", cmd, msg)
				}
				if IsPlainConfigRead(cmd) {
					t.Errorf("IsPlainConfigRead(%q) = true; the path layer would exempt it", cmd)
				}
			}
		}
		if blocked, _ := selfProtectVerdict(t, stmt); !blocked {
			t.Errorf("control: the statement alone is not blocked: %q", stmt)
		}
	}

	// A CR with nothing after it but blanks and CRs runs one statement: a
	// read main exempted, and still exempted. A trailing CRLF was no plain
	// read on main (the LF ends it), and is not now.
	for _, r := range []struct {
		cmd   string
		plain bool
	}{
		{"cat " + cfg, true},
		{"cat " + cfg + cr, true},
		{"grep -n disable_rules " + cfg + " " + cr + cr, true},
		{"cat " + cfg + cr + "\n", false},
		{"cat" + cr + "sed -i s/x/y/ " + cfg, false},
	} {
		blocked, _ := selfProtectVerdict(t, r.cmd)
		if blocked == r.plain || IsPlainConfigRead(r.cmd) != r.plain {
			t.Errorf("%q: blocked %v, IsPlainConfigRead %v; want a plain read %v", r.cmd, blocked, IsPlainConfigRead(r.cmd), r.plain)
		}
	}
}

// Pinned gap, not closed here (#5073): a CR before a quote-spliced write.
// The raw text no longer counts as a plain read, but the config-touch pattern
// matches only the dequoted reading, and that reading (mvdan's bash parser
// reads the CR as a blank) holds no CR, so the exclusion is granted there and
// the middleware alone lets it through, as on main. bash, which runs the
// shell hook's commands, reads the CR as part of a word, so there this text
// is one read. What does block it: on a managed host's shell hook the path
// layer, because IsPlainConfigRead(raw) is now false
// (TestManagedPlainRead_CarriageReturnEndsTheRead_5073 in internal/cli), and
// on the MCP proxies the config guard (internal/mcp, TestConfigGuard_
// CarriageReturnAfterARead_5073). Closing it here means granting this rule's
// exclusion to a reading only when the raw text is a plain read too
// (ExcludeRawOnly), a rule change outside #5073.
func TestSelfProtect_ConfigTouch_CRBeforeQuoteSplice_PinnedGap_5073(t *testing.T) {
	spliced := "~/.agentshi'e'" + "ld/policy.yaml"
	cmd := "cat x\rsed -i s/a/b/ " + spliced
	if IsPlainConfigRead(cmd) {
		t.Fatalf("IsPlainConfigRead(%q) = true; the raw text is two PowerShell statements", cmd)
	}
	if blocked, msg := selfProtectVerdict(t, cmd); blocked {
		t.Fatalf("%q blocked (%s): the gap is closed; update this test and its comment", cmd, msg)
	}
	// Control: behind a semicolon the same splice is blocked, on the dequoted
	// reading too: that reading keeps the separator (as a newline), so it is
	// no plain read there.
	if blocked, _ := selfProtectVerdict(t, "cat x; sed -i s/a/b/ "+spliced); !blocked {
		t.Fatal("control: the semicolon spelling is not blocked")
	}
}
