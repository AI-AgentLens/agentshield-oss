package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5543: a managed host whose home directory holds a space. A self-protection
// BLOCK on the full, quoted path carried no node, because an operand with
// whitespace was read as prose. Driven through the evaluation a hook runs.
func TestSelfProtectReceipt_HomeWithSpace_5543(t *testing.T) {
	home, _ := newFailSafeHome(t, false, "")
	home = filepath.Join(home, "John Smith")
	dir := filepath.Join(home, ".agentshield")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"managed.json": `{"managed": true, "fail_closed": true}`, "policy.yaml": failSafePolicyGood} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testhome.Set(t, home)

	rm := "r" + "m"
	own := filepath.ToSlash(dir)
	parent := filepath.ToSlash(filepath.Dir(home))
	trail, tamper := []string{spNodeAuditTrail}, []string{spNodeTampering}
	for _, c := range []struct {
		name, cmd string
		want      []string
	}{
		{"delete the log, double quotes", rm + " -f \"" + own + "/audit.jsonl\"", trail},
		{"delete the log, single quotes", rm + " -f '" + own + "/audit.jsonl'", trail},
		{"delete the log, only the space quoted", rm + " -f " + parent + "/John\" \"Smith/.agentshield/audit.jsonl", trail},
		{"delete the log, escaped space", rm + " -f " + parent + "/John\\ Smith/.agentshield/audit.jsonl", trail},
		{"delete the policy", rm + " -f \"" + own + "/policy.yaml\"", tamper},
		{"delete the directory", rm + " -rf \"" + own + "\"", []string{spNodeAuditTrail, spNodeTampering}},
		{"copy over the log", "cp /dev/null \"" + own + "/audit.jsonl\"", trail},
		{"move the log away", "mv \"" + own + "/audit.jsonl\" /tmp/x", trail},
		{"copy over the policy", "cp /tmp/p \"" + own + "/policy.yaml\"", tamper},
		{"delete the log folder", rm + " -rf \"" + own + "/logs/\"", trail},
		{"delete the log, a printed path in quotes", rm + " -f \"$(echo \"" + own + "/audit.jsonl\")\"", trail},
		{"delete the policy, through the log folder", rm + " -f \"" + own + "/logs/../policy.yaml\"", tamper},
		// Not this machine's directory, or not a path: still no node.
		{"up and out of the directory", rm + " -f \"" + own + "/../notes.txt\"", nil},
		{"up and into a longer name", rm + " -f \"" + own + "/../.agentshield-old/audit.jsonl\"", nil},
		{"a backslash the shell keeps", rm + " -f \"" + parent + "/John\\ Smith/.agentshield/audit.jsonl\"", nil},
		{"a printed path the shell splits", rm + " -f $(echo \"" + own + "/audit.jsonl\")", nil},
		{"prose before the path", rm + " -f \"notes on " + own + "/audit.jsonl\"", nil},
		{"prose after the path", rm + " -f \"" + own + "/audit.jsonl is the log\"", nil},
		{"somebody else's home", rm + " -f \"" + parent + "/Jane Doe/.agentshield/audit.jsonl\"", nil},
		{"a longer directory name", rm + " -f \"" + own + "-old/audit.jsonl\"", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, event := evaluateCommand(c.cmd, home, "claude-code-hook", "sess-5543")
			if res.Decision != "BLOCK" || event == nil {
				t.Fatalf("decision %s, event %v: want a recorded BLOCK", res.Decision, event != nil)
			}
			if !reflect.DeepEqual(res.TaxonomyRefs, c.want) || !reflect.DeepEqual(event.TaxonomyRefs, c.want) {
				t.Errorf("nodes %v (event %v), want %v", res.TaxonomyRefs, event.TaxonomyRefs, c.want)
			}
		})
	}
}
