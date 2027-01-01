package policy

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A leading "**/" matches any number of directories (ADR-072). In args_none
// that silences a rule on more commands, so a shipped rule may not use it
// there without a review of what it silences.
func TestShippedExcludesHaveNoAnyDepthGlob(t *testing.T) {
	excludes, deep := 0, 0
	var walk func(n *yaml.Node, file, key string)
	walk = func(n *yaml.Node, file, key string) {
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				walk(n.Content[i+1], file, n.Content[i].Value)
			}
			return
		}
		if n.Kind == yaml.ScalarNode {
			anyDepth := strings.HasPrefix(n.Value, "**/")
			switch key {
			case "args_none":
				excludes++
				if anyDepth {
					t.Errorf("%s:%d: args_none pattern %q", file, n.Line, n.Value)
				}
			case "args_any":
				if anyDepth {
					deep++
				}
			}
			return
		}
		for _, c := range n.Content {
			walk(c, file, key)
		}
	}
	err := filepath.WalkDir("../../packs", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".yaml" {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return err
		}
		walk(&doc, p, "")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if excludes == 0 {
		t.Fatal("no args_none pattern found: the walk reads nothing")
	}
	t.Logf("%d args_none patterns, %d args_any patterns of any depth", excludes, deep)
}
