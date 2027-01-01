package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A rule's pattern is compiled once per process, by cachedRegexp. Six places
// compiled it again on every tool call until 2026-12-31, four of them for each
// argument value.
func TestRulePatternsCompileOnlyInTheCache(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var at []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i := strings.Count(string(src), "regexp.Compile("); i > 0; i-- {
			at = append(at, f)
		}
	}
	if len(at) != 1 || at[0] != "policy.go" {
		t.Errorf("regexp.Compile( in %v; want one, in cachedRegexp (policy.go)", at)
	}
}

func BenchmarkShippedPacks_ToolCall(b *testing.B) {
	ev := mcpEvaluatorFromDirs(b, mcpPacksDir())
	calls := []struct {
		tool string
		args map[string]interface{}
	}{
		{"read_file", map[string]interface{}{"path": "/home/user/project/README.md"}},
		{"write_file", map[string]interface{}{"path": "/home/user/project/a.go", "content": strings.Repeat("x := 1\n", 40)}},
		{"search", map[string]interface{}{"query": "how to parse yaml", "limit": 10}},
	}
	for i := 0; b.Loop(); i++ {
		c := calls[i%len(calls)]
		ev.EvaluateToolCall(c.tool, c.args)
	}
}
