package cli

import (
	"runtime"
	"strings"
	"testing"
)

// The dry-run reading layer (#3798) through the real hook: on by default, it
// BLOCKs a payload piped into a shell named by $SHELL, under the payload's
// own rule, with a dry_run note on the audit record that does not quote the
// payload; `analyzer: {dry_run: false}` in agentshield.yaml turns it off,
// and the same call decides what it decided before the layer existed.
func TestHook_DryRunLayer_DefaultOnAndKillSwitch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364): the payload decides as before it")
	}
	payload := "r" + "m -rf /" // assembled: the hook on this machine reads test sources
	cmd := "echo '" + payload + "' | $SHELL"

	on := proxyHome(t, "mode: enforce\n")
	inv := invokeAgentshield(t, on, []string{"agentshield", "hook"}, stdinPipe, erBash(cmd))
	rec := lastHookRecord(t, on)
	if inv.code != 2 || rec["decision"] != "BLOCK" {
		t.Fatalf("default: exit %d, decision %v; want exit 2 and BLOCK", inv.code, rec["decision"])
	}
	rules := erStrings(rec["triggered_rules"])
	notes, _ := rec["notes"].([]interface{})
	var detail string
	for _, n := range notes {
		m, _ := n.(map[string]interface{})
		if m["kind"] == "dry_run" {
			detail, _ = m["detail"].(string)
			if m["rule"] != rules[0] {
				t.Errorf("note rule %v; want the record's first rule %s", m["rule"], rules[0])
			}
		}
	}
	if detail != "stdin reached a shell named by $SHELL" {
		t.Errorf("dry_run note detail %q (notes %v); want the $SHELL detail", detail, notes)
	}
	if strings.Contains(detail, "-rf") {
		t.Errorf("the note quotes the payload: %q", detail)
	}

	off := proxyHome(t, "mode: enforce\nanalyzer:\n  dry_run: false\n")
	inv = invokeAgentshield(t, off, []string{"agentshield", "hook"}, stdinPipe, erBash(cmd))
	rec = lastHookRecord(t, off)
	if inv.code == 2 || rec["decision"] == "BLOCK" {
		t.Errorf("dry_run: false: exit %d, decision %v; want the as-written decision, not BLOCK", inv.code, rec["decision"])
	}
	if strings.Contains(strings.Join(erStrings(rec["triggered_rules"]), ","), "rm") {
		t.Errorf("dry_run: false still names the payload's rule: %v", rec["triggered_rules"])
	}
}
