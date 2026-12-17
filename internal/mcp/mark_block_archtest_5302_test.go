package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// TestProxyScannerChain_RaisesBlockOnlyThroughMarkBlock_5302: every site in
// the proxies' tools/call scanner chain (MessageHandler.HandleToolCall) that
// raises the verdict to BLOCK does it through MCPEvalResult.markBlock, never
// by setting Decision itself.
//
// Why: a scanner runs only while the verdict is below BLOCK, so the rules
// already on the record (the matcher's AUDIT rules, an AUDIT-level scanner's
// ids) did not decide the scanner's BLOCK. markBlock records them as riders,
// so the policy's enforce_rules (#5302) count only the scanner's own ids as
// deciders, and a kept record puts those first.
//
// Each site then records which of its own findings decided the BLOCK
// (decideAppended, by each finding's decision). A site that raises BLOCK
// without both leaves the BLOCK with no deciders recorded, and audit-only
// mode lowers it whatever is listed: an under-keep toward main's behaviour,
// never a BLOCK by association. This test fails on such a site.
func TestProxyScannerChain_RaisesBlockOnlyThroughMarkBlock_5302(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "handler.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var chain *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "HandleToolCall" && fd.Recv != nil {
			chain = fd
		}
	}
	if chain == nil {
		t.Fatal("handler.go has no MessageHandler.HandleToolCall: point this test at the proxies' tools/call chain")
	}
	direct, marks := blockRaises(chain)
	for _, pos := range direct {
		t.Errorf("handler.go:%d sets a BLOCK decision directly in HandleToolCall; call result.markBlock() before appending the scanner's ids", fset.Position(pos).Line)
	}
	for _, pos := range marksWithoutDecision(chain) {
		t.Errorf("handler.go:%d raises BLOCK with markBlock() but records no deciders: call result.decideAppended(...) after appending the scanner's ids", fset.Position(pos).Line)
	}
	// The denominator: the chain's ten BLOCK-raising scanners. Fewer means the
	// walk stopped seeing them, and zero direct sites would prove nothing.
	if marks < 10 {
		t.Errorf("found %d markBlock() calls in HandleToolCall, want at least 10: the check no longer sees the scanner chain", marks)
	}

	// The check can fail: a chain that sets the decision itself is caught.
	const bad = `package x
func (h *MessageHandler) HandleToolCall() {
	if result.Decision != "BLOCK" {
		result.Decision = "BLOCK"
	}
	if x {
		res.Decision = policy.DecisionBlock
	}
	result.markBlock()
}`
	g, err := parser.ParseFile(token.NewFileSet(), "bad.go", bad, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if direct, marks := blockRaises(g.Decls[0].(*ast.FuncDecl)); len(direct) != 2 || marks != 1 {
		t.Errorf("negative control: %d direct sites and %d markBlock calls found, want 2 and 1", len(direct), marks)
	}
	const undecided = `package x
func (h *MessageHandler) HandleToolCall() {
	if a {
		result.markBlock()
		result.TriggeredRules = append(result.TriggeredRules, "x")
	}
	if b {
		result.markBlock()
		result.decideAppended()
	}
}`
	u, err := parser.ParseFile(token.NewFileSet(), "undecided.go", undecided, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if got := marksWithoutDecision(u.Decls[0].(*ast.FuncDecl)); len(got) != 1 {
		t.Errorf("negative control: %d markBlock sites without decideAppended found, want 1", len(got))
	}
}

// marksWithoutDecision returns the positions of the blocks in fn that call
// markBlock() and never call decideAppended().
func marksWithoutDecision(fn *ast.FuncDecl) []token.Pos {
	calls := func(n ast.Node, name string) bool {
		found := false
		ast.Inspect(n, func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
					found = true
				}
			}
			return !found
		})
		return found
	}
	var out []token.Pos
	ast.Inspect(fn, func(n ast.Node) bool {
		b, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for _, st := range b.List {
			es, ok := st.(*ast.ExprStmt)
			if !ok {
				continue
			}
			if c, ok := es.X.(*ast.CallExpr); ok {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "markBlock" && !calls(b, "decideAppended") {
					out = append(out, st.Pos())
				}
			}
		}
		return true
	})
	return out
}

// blockRaises returns the positions in fn where a `.Decision` field is set to
// BLOCK ("BLOCK" or policy.DecisionBlock), and the number of markBlock()
// calls.
func blockRaises(fn *ast.FuncDecl) (direct []token.Pos, marks int) {
	isBlock := func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(v.Value)
			return err == nil && s == "BLOCK"
		case *ast.SelectorExpr:
			return v.Sel.Name == "DecisionBlock"
		case *ast.Ident:
			return v.Name == "DecisionBlock"
		}
		return false
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range v.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Decision" || i >= len(v.Rhs) {
					continue
				}
				if isBlock(v.Rhs[i]) {
					direct = append(direct, v.Pos())
				}
			}
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "markBlock" {
				marks++
			}
		}
		return true
	})
	return direct, marks
}
