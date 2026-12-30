package shellparse

import (
	"path"

	"mvdan.cc/sh/v3/syntax"
)

// RunsSelfMgmtCommand reports whether a command in text is itself a call of
// `agentshield <self-management subcommand>`: the program word, after any
// execution wrappers, is named agentshield and the word right after it is one
// of selfMgmtSubcommands, both written out literally.
//
// intent.go's is_self_mgmt label used to be the words alone, found anywhere
// in a statement's text. A trailing comment, an argument, a redirect target
// or another program's path that held them earned the label, and a BLOCK
// rule that carries it then only recorded (#5628). The words still have to be
// there; this adds that they are a command, so it can only take the label
// away.
//
// It looks at command positions only: the commands of a pipeline, a list, a
// block, a subshell, a loop, a conditional or a function body. It does not
// look inside a word, so a call in a command substitution, a quoted string or
// a comment does not count. A statement the splitter hands over is one simple
// command in the common case, and then this is "the statement's own program
// is agentshield".
//
// Not judged here, and still accepted: what the call's own arguments do (a
// substitution in an argument runs before the call, #3979), and whether the
// name agentshield still finds the installed program (a function, an alias or
// a file of that name on another path).
//
// False when text does not parse.
func RunsSelfMgmtCommand(text string) bool {
	file, err := ParseText(text, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return false
	}
	return stmtsRunSelfMgmt(file.Stmts)
}

func stmtsRunSelfMgmt(stmts []*syntax.Stmt) bool {
	for _, s := range stmts {
		if s != nil && cmdRunsSelfMgmt(s.Cmd) {
			return true
		}
	}
	return false
}

func cmdRunsSelfMgmt(cmd syntax.Command) bool {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return callIsSelfMgmt(c)
	case *syntax.BinaryCmd:
		return stmtsRunSelfMgmt([]*syntax.Stmt{c.X, c.Y})
	case *syntax.Block:
		return stmtsRunSelfMgmt(c.Stmts)
	case *syntax.Subshell:
		return stmtsRunSelfMgmt(c.Stmts)
	case *syntax.IfClause:
		for clause := c; clause != nil; clause = clause.Else {
			if stmtsRunSelfMgmt(clause.Cond) || stmtsRunSelfMgmt(clause.Then) {
				return true
			}
		}
	case *syntax.WhileClause:
		return stmtsRunSelfMgmt(c.Cond) || stmtsRunSelfMgmt(c.Do)
	case *syntax.ForClause:
		return stmtsRunSelfMgmt(c.Do)
	case *syntax.CaseClause:
		for _, item := range c.Items {
			if stmtsRunSelfMgmt(item.Stmts) {
				return true
			}
		}
	case *syntax.TimeClause:
		return stmtsRunSelfMgmt([]*syntax.Stmt{c.Stmt})
	case *syntax.FuncDecl:
		return stmtsRunSelfMgmt([]*syntax.Stmt{c.Body})
	}
	return false
}

// callIsSelfMgmt: the call's program, after wrappers, is agentshield and its
// next word is a self-management subcommand.
func callIsSelfMgmt(call *syntax.CallExpr) bool {
	if len(call.Args) < 2 {
		return false
	}
	target, _ := execWrapperTarget(call)
	if target+1 >= len(call.Args) {
		return false
	}
	name, literal := literalWordValue(call.Args[target])
	if !literal || path.Base(NormalizeExecName(name)) != "agentshield" {
		return false
	}
	sub, literal := literalWordValue(call.Args[target+1])
	return literal && selfMgmtSubcommands[sub]
}
