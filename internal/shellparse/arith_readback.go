package shellparse

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// # Arithmetic on a value read back (#5460, class 3)
//
// Bash evaluates a parameter named in an arithmetic context as an expression,
// recursively, and an array subscript inside that expression is expanded,
// command substitutions included: with x='a[$(cmd)]', `echo $((x))` runs cmd
// (bash 5.3; zsh 5.9 does not). So a heredoc body written to a file and read
// back into a variable runs as soon as arithmetic touches the variable, with
// no executor anywhere on the line:
//
//	cat > n.txt <<'EOF'
//	a[$(cmd)]
//	EOF
//	read -r x < n.txt; echo $((x))
//
// lineEvaluatesReadBackArithmetic voids the line when it both
//
//   - binds a variable from a file or stdin: `read`, `mapfile`, `readarray`,
//     an assignment whose value holds a command substitution (`x=$(cat …)`,
//     `local x=$(…)`, `a=($(…))`), or a for/select loop over one; and
//   - has an arithmetic context that references a parameter: `$((…))`,
//     `$[…]`, `((…))`, `let`, `for ((…))`, an array subscript (`${a[i]}`,
//     `a[i]=v`), a `${v:off:len}` slice, an arithmetic test in `[[ … ]]`
//     (`-eq`, `-lt`, …), or an integer attribute (`declare -i`, `integer`),
//     which makes every later assignment arithmetic.
//
// "References a parameter" is anything in the expression but a number
// constant (`1`, `0x1f`, `16#ff`), because the evaluation is recursive: `y`
// whose value is `x` reaches x. Which variable was bound and which is
// evaluated is not tracked; both are only presence tests on the line, so this
// can only withdraw exemptions. Not here: a command substitution evaluated in
// arithmetic directly (`$(( $(cat f) ))`, no bound variable).
func lineEvaluatesReadBackArithmetic(file *syntax.File) bool {
	binds, arith := false, false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			if words := callWordsDequoted(n); len(words) > 0 {
				switch path.Base(NormalizeExecName(words[0])) {
				case "read", "mapfile", "readarray":
					binds = true
				}
			}
		case *syntax.Assign:
			if hasCmdSubst(n) {
				binds = true
			}
			if n.Index != nil && arithmReferencesParam(n.Index) {
				arith = true
			}
		case *syntax.WordIter:
			for _, w := range n.Items {
				if hasCmdSubst(w) {
					binds = true
				}
			}
		case *syntax.ArithmExp:
			arith = arith || arithmReferencesParam(n.X)
		case *syntax.ArithmCmd:
			arith = arith || arithmReferencesParam(n.X)
		case *syntax.LetClause:
			for _, e := range n.Exprs {
				arith = arith || arithmReferencesParam(e)
			}
		case *syntax.CStyleLoop:
			for _, e := range []syntax.ArithmExpr{n.Init, n.Cond, n.Post} {
				arith = arith || arithmReferencesParam(e)
			}
		case *syntax.ParamExp:
			if n.Index != nil && !allElements(n.Index) && arithmReferencesParam(n.Index) {
				arith = true
			}
			if n.Slice != nil && (arithmReferencesParam(n.Slice.Offset) || arithmReferencesParam(n.Slice.Length)) {
				arith = true
			}
		case *syntax.BinaryTest:
			if arithmTest(n.Op) && (testOperandReferencesParam(n.X) || testOperandReferencesParam(n.Y)) {
				arith = true
			}
		case *syntax.DeclClause:
			if declaresInteger(n) {
				arith = true
			}
		}
		return !(binds && arith)
	})
	return binds && arith
}

// allElements: the `[@]` and `[*]` of `${a[@]}`, which are not arithmetic.
func allElements(e syntax.ArithmExpr) bool {
	w, ok := e.(*syntax.Word)
	if !ok {
		return false
	}
	v, whole := literalWordValue(w)
	return whole && (v == "@" || v == "*")
}

func hasCmdSubst(n syntax.Node) bool {
	found := false
	syntax.Walk(n, func(m syntax.Node) bool {
		if _, ok := m.(*syntax.CmdSubst); ok {
			found = true
		}
		return !found
	})
	return found
}

// numberConstantRe: a bash integer constant (decimal, octal, 0x hex, or
// base#digits, whose digits may be letters, `@` and `_`).
var numberConstantRe = regexp.MustCompile(`^[0-9][0-9A-Za-z@_#]*$`)

// arithmReferencesParam: an arithmetic expression whose leaves are anything
// but number constants. A nil expression references nothing.
func arithmReferencesParam(e syntax.ArithmExpr) bool {
	if e == nil {
		return false
	}
	refs := false
	syntax.Walk(e, func(n syntax.Node) bool {
		if w, ok := n.(*syntax.Word); ok {
			v, whole := literalWordValue(w)
			if !whole || !numberConstantRe.MatchString(v) {
				refs = true
			}
			return false
		}
		return !refs
	})
	return refs
}

// arithmIdentStartRe: an identifier that is not the tail of a number
// constant (`0x1f`, `16#ff`).
var arithmIdentStartRe = regexp.MustCompile(`(^|[^0-9A-Za-z_#@])[A-Za-z_]`)

// testOperandReferencesParam: an operand of a `[[ … -eq … ]]` test, which
// mvdan/sh keeps as a word although bash evaluates it as arithmetic.
func testOperandReferencesParam(e syntax.TestExpr) bool {
	w, ok := e.(*syntax.Word)
	if !ok {
		return false
	}
	v, whole := literalWordValue(w)
	return !whole || arithmIdentStartRe.MatchString(v)
}

// declaresInteger: `declare -i`, `typeset -i`, `local -i`, `export -i`,
// `readonly -i` (bundled or not), an option spelled at run time, or zsh's
// `integer`.
func declaresInteger(d *syntax.DeclClause) bool {
	if d.Variant == nil {
		return false
	}
	switch d.Variant.Value {
	case "integer":
		return true
	case "declare", "typeset", "local", "export", "readonly":
	default:
		return false
	}
	for _, a := range d.Args {
		if a.Name != nil || !a.Naked || a.Value == nil {
			continue
		}
		opt := leadingLiteral(a.Value)
		if !strings.HasPrefix(opt, "-") {
			continue
		}
		if _, whole := literalWordValue(a.Value); !whole || strings.ContainsRune(opt, 'i') {
			return true
		}
	}
	return false
}
