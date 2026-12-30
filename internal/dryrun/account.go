package dryrun

import (
	"bytes"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// Deterministic accounting.
//
// A run is bounded by what it does, counted on the session, so the same
// command stops at the same place on an idle laptop and on a busy
// shield-server: steps (each statement and each call the interpreter starts,
// guardedCtx.Err), work (bytes the run materializes: every call's arguments,
// every assigned value, every byte read from a pipe), launches (goroutines
// it starts: pipeline stages and background jobs) and calls. The wall clock,
// the process's allocation counter and its goroutine count are backstops,
// set well above anything a run inside these budgets reaches.
//
// Assignments do not reach a handler, so the run cannot see a value grow
// (`while x=$x$x; do :; done`) unless the script is instrumented: instrument
// puts a check after every assignment statement, and serialize a launch mark
// at the head of every pipeline stage and job. Neither changes what the
// script does, but for $?: a check sets the exit status the assignment left
// (0 or not 0), and a launch mark leaves 0, which only a `$?` read first
// thing in a stage or job could see (`false; echo $? &`).

const (
	// checkWord names the call instrument puts after an assignment: its
	// arguments are $? and the names assigned.
	checkWord = "__agentshield_dry_run_check__"
	// launchWord names the call serialize puts at the head of a pipeline
	// stage and a background job.
	launchWord = "__agentshield_dry_run_launch__"
	// chargeWord names the call instrument puts before a statement that
	// matches a pattern: its arguments are $?, then the statement's
	// patterns and the strings they are matched against.
	chargeWord = "__agentshield_dry_run_charge__"
	// readWord names the call instrument puts before a statement that reads
	// a variable or holds a here-document: its arguments are $?, the
	// literal bytes of its here-documents and here-strings, then each
	// variable it reads, as a word that reads the whole variable.
	readWord = "__agentshield_dry_run_read__"
	// statusWord is what a charge runs as: a program that exits with the
	// status the charge found, so the statement after it sees its $?.
	statusWord = "__agentshield_dry_run_status__"
)

// instrument rewrites f in place for the run's accounting. It runs after vet
// and serialize, on every text the interpreter runs: the command, a
// nested shell's text, and (printed back) eval, trap and `source /dev/stdin`
// text.
func instrument(f *syntax.File) {
	made := map[*syntax.Block]bool{}
	f.Stmts = instrumentList(f.Stmts, made)
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Block:
			if made[n] {
				return true
			}
			n.Stmts = instrumentList(n.Stmts, made)
		case *syntax.Subshell:
			n.Stmts = instrumentList(n.Stmts, made)
		case *syntax.IfClause:
			n.Cond = instrumentList(n.Cond, made)
			n.Then = instrumentList(n.Then, made)
		case *syntax.WhileClause:
			n.Cond = instrumentList(n.Cond, made)
			n.Do = instrumentList(n.Do, made)
		case *syntax.ForClause:
			n.Do = instrumentList(n.Do, made)
		case *syntax.CaseItem:
			n.Stmts = instrumentList(n.Stmts, made)
		case *syntax.CmdSubst:
			n.Stmts = instrumentList(n.Stmts, made)
		case *syntax.TimeClause:
			if n.Stmt != nil {
				n.Stmt = checkedOne(n.Stmt, made)
			}
		case *syntax.FuncDecl:
			// `f() cmd`: a body that is one command, in no list.
			if n.Body != nil {
				n.Body = checkedOne(n.Body, made)
			}
		case *syntax.BinaryCmd:
			// && and ||: serialize left no pipeline.
			n.X = checkedOne(n.X, made)
			n.Y = checkedOne(n.Y, made)
		}
		return true
	})
}

// instrumentList is list with a check after each assignment statement and a
// charge before each statement that matches a pattern.
func instrumentList(list []*syntax.Stmt, made map[*syntax.Block]bool) []*syntax.Stmt {
	var out []*syntax.Stmt
	for i, st := range list {
		out = append(out, charges(st)...)
		out = append(out, st)
		if names := assigns(st); names != nil && !(i+1 < len(list) && isCheck(list[i+1])) {
			out = append(out, callStmt(checkWord, append([]string{"$?"}, names...)...))
		}
	}
	if out == nil {
		return list
	}
	return out
}

// checkedOne is st, after a charge when it matches a pattern and followed by
// a check when it assigns, as one statement.
func checkedOne(st *syntax.Stmt, made map[*syntax.Block]bool) *syntax.Stmt {
	names, pre := assigns(st), charges(st)
	if names == nil && pre == nil {
		return st
	}
	list := append(pre, st)
	if names != nil {
		list = append(list, callStmt(checkWord, append([]string{"$?"}, names...)...))
	}
	b := &syntax.Block{Lbrace: st.Position, Rbrace: st.End(), Stmts: list}
	made[b] = true
	return &syntax.Stmt{Position: st.Position, Cmd: b}
}

// Pattern matching is work no handler sees: the interpreter compiles each
// pattern into a regular expression every time a statement uses it, and
// runs it over the string. A loop matching a 1 KiB pattern reached the
// wall-clock backstop inside the step budget, and so did one matching a
// large string. So a statement that matches ([[ x == p ]], [[ x =~ r ]],
// case, ${x#p} and its kin) is charged first: the charge call is handed
// the statement's patterns and the strings they are matched against, as
// the statement will expand them, and their bytes are counted against
// MaxPatternBytes. Pathname expansion is off (noglob): nothing on the fake
// filesystem ever matches, so a glob would only cost a compile.
//
// A word holding a command substitution or an arithmetic expansion is not
// handed over (it would run twice); its size is bounded by MaxWork, which
// counts what produced it. Nor is a word holding a pattern operation, which
// the charge's own expansion would run uncounted: each operation in it is
// charged by its own parts, and what it yields is no longer than its
// subject.

// patternWords are the patterns st matches and the strings it matches them
// against, or nil. Statements nested in st (a body, a command substitution)
// are charged on their own.
func patternWords(st *syntax.Stmt) []*syntax.Word {
	var words []*syntax.Word
	add := func(ws ...*syntax.Word) {
		for _, w := range ws {
			if w != nil && !runsSomething(w) && !hasPatternOp(w) {
				words = append(words, w)
			}
		}
	}
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			return n == st
		case *syntax.CmdSubst, *syntax.ProcSubst:
			return false
		case *syntax.BinaryTest:
			if isMatchOp(n.Op) {
				x, _ := n.X.(*syntax.Word)
				y, _ := n.Y.(*syntax.Word)
				add(x, y)
			}
		case *syntax.CaseClause:
			add(n.Word)
			for _, it := range n.Items {
				add(it.Patterns...)
			}
		case *syntax.ParamExp:
			if n.Exp != nil && isPatternOp(n.Exp.Op) {
				add(subjectOf(n), n.Exp.Word)
			}
		}
		return true
	})
	return words
}

func isMatchOp(op syntax.BinTestOperator) bool {
	return op == syntax.TsMatch || op == syntax.TsMatchShort || op == syntax.TsNoMatch || op == syntax.TsReMatch
}

func isPatternOp(op syntax.ParExpOperator) bool {
	switch op {
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix,
		syntax.UpperFirst, syntax.UpperAll, syntax.LowerFirst, syntax.LowerAll:
		return true
	}
	return false
}

// subjectOf is the string a pattern operation applies to: pe without its
// operation.
func subjectOf(pe *syntax.ParamExp) *syntax.Word {
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.ParamExp{Dollar: pe.Dollar, Rbrace: pe.Rbrace, Excl: pe.Excl, Param: pe.Param, Index: pe.Index}}}
}

// runsSomething reports a word whose expansion runs a statement or assigns:
// a command or process substitution, or an arithmetic expansion.
func runsSomething(w *syntax.Word) bool {
	found := false
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			found = true
		}
		return !found
	})
	return found
}

// hasPatternOp reports a pattern operation in w, outside a command
// substitution.
func hasPatternOp(w *syntax.Word) bool {
	found := false
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			return false
		case *syntax.ParamExp:
			if n.Exp != nil && isPatternOp(n.Exp.Op) {
				found = true
			}
		}
		return !found
	})
	return found
}

// charges are the calls instrument puts before st: a pattern charge and a
// read charge, either or both, or none.
func charges(st *syntax.Stmt) []*syntax.Stmt {
	var out []*syntax.Stmt
	if words := patternWords(st); words != nil {
		out = append(out, chargeStmt(chargeWord, words))
	}
	if lit, refs := readWords(st); lit > 0 || refs != nil {
		out = append(out, chargeStmt(readWord, append([]*syntax.Word{litWord(strconv.Itoa(lit))}, refs...)))
	}
	return out
}

// chargeStmt is a charge: word $? words...
func chargeStmt(word string, words []*syntax.Word) *syntax.Stmt {
	st := callStmt(word, "$?")
	c := st.Cmd.(*syntax.CallExpr)
	c.Args = append(c.Args, words...)
	return st
}

func litWord(s string) *syntax.Word {
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: s}}}
}

// Reading a variable is work no handler sees either: every expansion of a
// 1 MiB value copies or scans it (`[[ -n $x ]]`, `${#x}`, `${x:0:1}`, a
// command's prefix assignment, a here-document, an arithmetic expression
// naming it), and a loop of such statements reached the wall-clock
// backstop inside every budget (measured). So each statement that reads a
// variable is charged first: the read charge is handed every variable the
// statement reads, as a word that reads it whole ("${x}", "${a[@]}",
// "$@"), and its bytes count against MaxWork as any call's arguments do,
// with the literal bytes of the statement's here-documents and
// here-strings. A read inside a command substitution belongs to the
// statements inside it. Reading a value twice costs what the statement
// costs: the budget counts it once more than it runs.

// readWords are the literal here-document bytes of st and the variables it
// reads, or 0 and nil.
func readWords(st *syntax.Stmt) (lit int, refs []*syntax.Word) {
	seen := map[string]bool{}
	ref := func(pe *syntax.ParamExp) {
		if pe.Param == nil {
			return
		}
		name := pe.Param.Value
		switch name {
		case "?", "$", "!", "#", "-", "0", "_":
			return // a few bytes
		}
		p := &syntax.ParamExp{Dollar: pe.Dollar, Rbrace: pe.Rbrace, Excl: pe.Excl && pe.Names == 0, Param: &syntax.Lit{Value: name}}
		if pe.Index != nil {
			p.Index = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "@"}}}
		}
		key := name
		if p.Excl {
			key = "!" + name
		}
		if p.Index != nil {
			key += "[@]"
		}
		if seen[key] {
			return
		}
		seen[key] = true
		refs = append(refs, &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Parts: []syntax.WordPart{p}}}})
	}
	arith := func(x syntax.Node) {
		if x == nil {
			return
		}
		syntax.Walk(x, func(n syntax.Node) bool {
			if w, ok := n.(*syntax.Word); ok {
				if name := w.Lit(); syntax.ValidName(name) {
					ref(&syntax.ParamExp{Param: &syntax.Lit{Value: name}})
				}
			}
			return true
		})
	}
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			return n == st
		case *syntax.CmdSubst, *syntax.ProcSubst:
			return false
		case *syntax.ParamExp:
			ref(n)
			if n.Index != nil {
				arith(n.Index)
			}
			if n.Slice != nil {
				arith(n.Slice.Offset)
				arith(n.Slice.Length)
			}
		case *syntax.ArithmExp:
			arith(n.X)
		case *syntax.ArithmCmd:
			arith(n.X)
		case *syntax.LetClause:
			for _, x := range n.Exprs {
				arith(x)
			}
		case *syntax.BinaryTest:
			switch n.Op {
			case syntax.TsEql, syntax.TsNeq, syntax.TsLeq, syntax.TsGeq, syntax.TsLss, syntax.TsGtr:
				arith(n.X)
				arith(n.Y)
			}
		case *syntax.Redirect:
			for _, w := range []*syntax.Word{n.Hdoc, n.Word} {
				if w == nil || (w != n.Hdoc && n.Op != syntax.WordHdoc) {
					continue
				}
				for _, p := range w.Parts {
					if l, ok := p.(*syntax.Lit); ok {
						lit += len(l.Value)
					}
					if q, ok := p.(*syntax.SglQuoted); ok {
						lit += len(q.Value)
					}
				}
			}
		}
		return true
	})
	return lit, refs
}

// assigns returns the names a statement assigns in the current shell, or
// nil: an assignment-only simple command or a declaration builtin. A
// background job assigns in its own subshell.
func assigns(st *syntax.Stmt) []string {
	if st.Background {
		return nil
	}
	var names []string
	switch c := st.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) > 0 {
			return nil // a command's prefix assignments are its arguments' business
		}
		for _, a := range c.Assigns {
			if a.Name != nil {
				names = append(names, a.Name.Value)
			}
		}
	case *syntax.DeclClause:
		for _, a := range c.Args {
			if a.Name != nil {
				names = append(names, a.Name.Value)
			}
		}
	}
	return names
}

func isCheck(st *syntax.Stmt) bool {
	c, ok := st.Cmd.(*syntax.CallExpr)
	return ok && len(c.Args) > 0 && c.Args[0].Lit() == checkWord
}

// callStmt is a simple command: name, then each argument as a literal word,
// "$?" as the parameter.
func callStmt(name string, args ...string) *syntax.Stmt {
	words := []*syntax.Word{{Parts: []syntax.WordPart{&syntax.Lit{Value: name}}}}
	for _, a := range args {
		var part syntax.WordPart = &syntax.Lit{Value: a}
		if a == "$?" {
			part = &syntax.ParamExp{Short: true, Param: &syntax.Lit{Value: "?"}}
		}
		words = append(words, &syntax.Word{Parts: []syntax.WordPart{part}})
	}
	return &syntax.Stmt{Cmd: &syntax.CallExpr{Args: words}}
}

// printed is f as text the interpreter parses again: how eval, trap and
// `source /dev/stdin` run instrumented text, since the interpreter parses
// those itself.
func printed(f *syntax.File) (string, bool) {
	var b bytes.Buffer
	if err := syntax.NewPrinter().Print(&b, f); err != nil {
		return "", false
	}
	return b.String(), true
}

// prepare parses, vets and instruments text the interpreter would parse
// on its own, and returns it printed back. why is non-empty when it must not
// run; ok is false when it does not parse, in which case the interpreter
// fails to parse it too and runs none of it.
func (s *session) prepare(text string) (out string, f *syntax.File, why string, ok bool) {
	f, why = s.parse(text)
	if why == "parse error" {
		return "", nil, "", false
	}
	if why != "" {
		return "", nil, why, true
	}
	out, good := printed(f)
	if !good {
		return "", nil, "print", true
	}
	// The interpreter parses the printed text: its positions are the ones a
	// call there reports.
	again, err := shellparse.ParsePrinted(out, syntax.Variant(syntax.LangBash))
	if err != nil {
		return "", nil, "print", true
	}
	// And it runs what it parses, not f: a construct the print made (a
	// pattern word's `&` or `|` read back as an operator) would run on a
	// goroutine of the interpreter's.
	if !serializeOff.Load() && startsGoroutine(again) {
		return "", nil, "goroutine construct", true
	}
	return out, again, "", true
}

// varBytes is the size of a variable's value: its string, or its elements,
// each costing fieldCost more.
func varBytes(v expand.Variable) int {
	switch v.Kind {
	case expand.Indexed:
		n := 0
		for _, s := range v.List {
			n += len(s) + fieldCost
		}
		return n
	case expand.Associative:
		n := 0
		for k, s := range v.Map {
			n += len(k) + len(s) + fieldCost
		}
		return n
	}
	return len(v.Str)
}

// isAccountingWord reports whether name is one of instrument's calls. A
// script naming one itself is refused by vet.
func isAccountingWord(name string) bool {
	return strings.HasPrefix(name, "__agentshield_dry_run_")
}
