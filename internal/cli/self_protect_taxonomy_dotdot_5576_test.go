package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5576: on a managed host the receipt of a delete names the file the command
// reaches after `..` resolves, as a copy's or a move's does; and a quoted
// --target-directory under a home folder with a space is read as one path.
// Every command here is a BLOCK before and after: only the node differs.
func TestSelfProtectReceipt_DotDotAndTargetDirectory_5576(t *testing.T) {
	base, _ := newFailSafeHome(t, false, "")
	managedHome := func(t *testing.T, name string) string {
		t.Helper()
		home := filepath.Join(base, name)
		dir := filepath.Join(home, ".agentshield")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for file, body := range map[string]string{"managed.json": `{"managed": true, "fail_closed": true}`, "policy.yaml": failSafePolicyGood} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		testhome.Set(t, home)
		return home
	}

	rm := "r" + "m"
	const dir = "~/.agentshield"
	spaced := filepath.ToSlash(filepath.Join(base, "John Smith", ".agentshield"))
	trail, tamper := []string{spNodeAuditTrail}, []string{spNodeTampering}
	both := []string{spNodeAuditTrail, spNodeTampering}
	for _, c := range []struct {
		name, home, cmd string
		want            []string
	}{
		{"out of the directory", "plain", rm + " -f " + dir + "/../notes.txt", nil},
		{"into a longer name", "plain", rm + " -f " + dir + "/../.agentshield-old/notes.txt", nil},
		{"through the log folder to the policy", "plain", rm + " -f " + dir + "/logs/../policy.yaml", tamper},
		{"through the packs folder to the log", "plain", rm + " -f " + dir + "/packs/../audit.jsonl", trail},
		{"back to the directory itself", "plain", rm + " -rf " + dir + "/logs/..", both},
		{"a printed path", "plain", rm + " -f $(echo " + dir + "/logs/../policy.yaml)", tamper},
		{"a quoted ~ is a folder of that name, not the home folder", "plain", rm + " -rf '" + dir + "/logs/..'", nil},
		{"a relative path through the log folder", "plain", rm + " -f ./.agentshield/logs/../policy.yaml", tamper},
		{"up and back into the directory", "plain", rm + " -f \"$DIR/../.agentshield/policy.yaml\"", tamper},
		// Controls: no `..`, the node main gives.
		{"a relative path to the policy", "plain", rm + " -f ./.agentshield/policy.yaml", tamper},
		{"a relative path to the log", "plain", rm + " -f ./.agentshield/audit.jsonl", trail},
		{"the policy", "plain", rm + " -f " + dir + "/policy.yaml", tamper},
		{"the log folder, trailing slash", "plain", rm + " -rf " + dir + "/logs/", trail},
		{"the directory, trailing slash", "plain", rm + " -rf " + dir + "/", both},
		{"the directory's contents", "plain", rm + " -rf " + dir + "/*", both},

		{"copy a log into the directory", "John Smith", `cp --target-directory="` + spaced + `" /tmp/audit.jsonl`, trail},
		{"copy a policy into the directory", "John Smith", `cp --target-directory="` + spaced + `" /tmp/policy.yaml`, tamper},
		{"copy a log into the packs folder", "John Smith", `cp --target-directory="` + spaced + `/packs" /tmp/audit.jsonl`, tamper},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, event := evaluateCommand(c.cmd, managedHome(t, c.home), "claude-code-hook", "sess-5576")
			if res.Decision != "BLOCK" || event == nil {
				t.Fatalf("decision %s, event %v: want a recorded BLOCK", res.Decision, event != nil)
			}
			if !reflect.DeepEqual(res.TaxonomyRefs, c.want) || !reflect.DeepEqual(event.TaxonomyRefs, c.want) {
				t.Errorf("nodes %v (event %v), want %v", res.TaxonomyRefs, event.TaxonomyRefs, c.want)
			}
		})
	}
}
