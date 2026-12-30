package policy

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// internalNoteRe finds notes a rule author wrote for us: which false
// positives a pattern leaves out, how the matcher works, an issue number, the
// tier of another rule. "eliminates the audit trail" and the like are fine.
var internalNoteRe = regexp.MustCompile(`(?i)\bFPs?\b|false positives? on|#\d{3,5}\b|fires-then-downgrades|excludes commands where|structural (?:matching|detection)|regex-based detection|\b(?:community|premium)[- ](?:rule|pack|regex|tier)|does not fire when`)

// TestRuleReasonsAreWrittenForTheCustomer: a rule's reason is printed in the
// block message, stored in the audit log and shown on the dashboard, so it
// says what was attempted and why it is risky (#5239). Notes about the rule go
// in a YAML comment.
func TestRuleReasonsAreWrittenForTheCustomer(t *testing.T) {
	read := 0
	err := filepath.WalkDir(filepath.Join("..", "..", "packs"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var pack struct {
			Rules []struct {
				ID      string `yaml:"id"`
				Reason  string `yaml:"reason"`
				Message string `yaml:"message"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &pack); err != nil {
			return err
		}
		for _, r := range pack.Rules {
			for _, text := range []string{r.Reason, r.Message} {
				if text == "" {
					continue
				}
				read++
				if note := internalNoteRe.FindString(text); note != "" {
					t.Errorf("%s: the reason of %s holds an internal note (%q). Customers read it: say what was attempted and why it is risky, and move the note to a YAML comment.\n  %s",
						filepath.Base(path), r.ID, note, text)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The community tree alone holds over 1,000.
	if read < 500 {
		t.Fatalf("only %d reasons read; the walk is broken, not clean", read)
	}

	for text, want := range map[string]bool{
		"Force pushing to main is blocked. Structural matching handles any order.": true,
		"Reads the metadata service (#5082).":                                      true,
		"Deletes the log sink, which eliminates the audit trail.":                  false,
	} {
		if got := internalNoteRe.MatchString(text); got != want {
			t.Errorf("control: %q matched %v, want %v", text, got, want)
		}
	}
}
