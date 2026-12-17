package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// harnessToolMethod is the one evaluator entry point that lets a rule's
// exclude_when_harness_tool skip the rule (#5324). Which surface says a call
// is the harness's own built-in tool is decided here, not by the rule: only a
// surface that sees the harness's own name space may call it.
const harnessToolMethod = "EvaluateHarnessToolCall"

// harnessToolCallers are the only places allowed to call it, keyed
// "file:Function", with the reason. The MCP proxies and shield-server must
// never appear: there a bare name is an MCP server's tool.
var harnessToolCallers = map[string]string{
	"internal/cli/hook.go:readToolCall":       "the hook's tool path, on Claude Code's own PreToolUse event (claudeCodePreToolUse)",
	"internal/cli/mcp_eval.go:mcpEvalVerdict": "mcp-eval, which predicts that hook path",
}

// harnessToolRefs counts references to the method outside internal/mcp,
// keyed "file:Function". Any selector with that name counts, whatever its
// receiver, so a wrapper or a method value cannot slip past.
func harnessToolRefs(files []goFile) map[string]int {
	refs := map[string]int{}
	for _, f := range files {
		if f.pkg == "internal/mcp" {
			continue
		}
		for _, decl := range f.file.Decls {
			scope := "<package scope>"
			if d, ok := decl.(*ast.FuncDecl); ok {
				scope = funcName(d)
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == harnessToolMethod {
					refs[f.rel+":"+scope]++
				}
				return true
			})
		}
	}
	return refs
}

func TestHarnessToolEntryPointCallers(t *testing.T) {
	refs := harnessToolRefs(moduleFiles(t, moduleRoot(t), parser.SkipObjectResolution))
	for k, n := range refs {
		if _, ok := harnessToolCallers[k]; !ok {
			t.Errorf("%s calls %s %d time(s), and is not a registered caller.\n"+
				"  Only a surface that can tell the harness's own built-in tools from MCP server\n"+
				"  tools may say a call is the harness's own (#5324). The proxies and shield-server\n"+
				"  never can. If this surface can, register it in harnessToolCallers with why.", k, harnessToolMethod, n)
		}
	}
	// Denominator: every registered caller is found, so the finder sees them.
	for k := range harnessToolCallers {
		if refs[k] == 0 {
			t.Errorf("registered caller %s no longer calls %s: delete it, or the finder is blind", k, harnessToolMethod)
		}
	}
	for k := range refs {
		if strings.HasPrefix(k, "cmd/shield-server/") || strings.Contains(k, "mcp_proxy") || strings.Contains(k, "mcp_http_proxy") || strings.HasPrefix(k, "internal/mcp/") {
			t.Errorf("%s calls %s: that surface reads every name as an MCP server's tool", k, harnessToolMethod)
		}
	}
}

// The finder on hand-written sources: a call, a method value and package
// scope all count; internal/mcp itself does not.
func TestHarnessToolRefs_SelfTest(t *testing.T) {
	src := map[string]string{
		"cmd/shield-server/a.go": `package main
func one(ev *E) { ev.EvaluateHarnessToolCall("x", nil) }
func two(ev *E) { f := ev.EvaluateHarnessToolCall; _ = f }
var three = (&E{}).EvaluateHarnessToolCall
`,
		"internal/mcp/b.go": `package mcp
func (e *PolicyEvaluator) inner() { e.EvaluateHarnessToolCall("x", nil) }
`,
	}
	fset := token.NewFileSet()
	var files []goFile
	for rel, s := range src {
		f, err := parser.ParseFile(fset, rel, s, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, goFile{rel: rel, pkg: rel[:strings.LastIndex(rel, "/")], file: f})
	}
	got := harnessToolRefs(files)
	want := map[string]int{
		"cmd/shield-server/a.go:one":             1,
		"cmd/shield-server/a.go:two":             1,
		"cmd/shield-server/a.go:<package scope>": 1,
	}
	if len(got) != len(want) {
		t.Fatalf("refs = %v, want %v", got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("refs[%s] = %d, want %d (all: %v)", k, got[k], n, got)
		}
	}
}
