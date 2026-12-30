package shellparse

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// # Parameters written outside an assignment (#5437, closing #5104's list)
//
// lineRebindsCommandLookup and CommandLineIsPure's environment walk read the
// line's ASSIGNMENTS (`PATH=…`, `export GIT_DIR=…`, `declare …`) and the
// read/mapfile/readarray/unset operands. A shell also writes a parameter by
// name in these places, each executed in bash 3.2, bash 5.3 and zsh 5.9
// before it went in (`PATH=/bin; <spelling>; echo $PATH`):
//
//   - a loop variable: `for PATH in e; do cat; done`, `select PATH in …`
//     (the #5437 review's probe c3; zsh `for path in` is the same node);
//   - arithmetic assignment, in every arithmetic context mvdan/sh parses:
//     `let PATH=0`, `((PATH=0))`, `$((PATH=0))`, `for ((PATH=0;;))`, an
//     array subscript `x[PATH=0]=1`, and `++`/`--`;
//   - an operand of an arithmetic test in `[[ … ]]` (`-eq`, `-lt`, …), which
//     bash and zsh evaluate as arithmetic: `[[ 1 -eq PATH=0 ]]`. `[` and
//     `test` do not (checked), so they are not here;
//   - zsh `set -A NAME …` / `set +A NAME …`, and bash `wait -p NAME`;
//   - bash `set -k` / `set -o keyword` makes every NAME=value word of a
//     later command an assignment, so it counts as writing every name.
//
// zsh's own loop spellings (`for PATH (e) cat`, `foreach … end`, the short
// `for x in e; cat`) do not parse as bash, and a line that does not parse is
// already impure.
//
// The predicate decides which names matter: the lookup parameters for
// purity's name trust (#5092), and the environment git and gh read for
// their purity (#5437). A name this cannot read (a computed one) counts.
func lineWritesParamOutsideAssignment(file *syntax.File, matters func(name string) bool) bool {
	hit := false
	nameWord := func(w syntax.ArithmExpr) {
		word, ok := w.(*syntax.Word)
		if !ok {
			return
		}
		v, whole := literalWordValue(word)
		if !whole || matters(lookupParamName(v)) {
			hit = true
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.WordIter:
			if n.Name != nil && matters(n.Name.Value) {
				hit = true
			}
		case *syntax.BinaryArithm:
			if arithmAssigns(n.Op) {
				nameWord(n.X)
			}
		case *syntax.UnaryArithm:
			if n.Op == syntax.Inc || n.Op == syntax.Dec {
				nameWord(n.X)
			}
		case *syntax.BinaryTest:
			if arithmTest(n.Op) && (arithmTextNames(n.X, matters) || arithmTextNames(n.Y, matters)) {
				hit = true
			}
		case *syntax.CallExpr:
			if callWritesParam(n, matters) {
				hit = true
			}
		}
		return !hit
	})
	return hit
}

func arithmAssigns(op syntax.BinAritOperator) bool {
	switch op {
	case syntax.Assgn, syntax.AddAssgn, syntax.SubAssgn, syntax.MulAssgn, syntax.QuoAssgn,
		syntax.RemAssgn, syntax.AndAssgn, syntax.OrAssgn, syntax.XorAssgn, syntax.ShlAssgn,
		syntax.ShrAssgn, syntax.AndBoolAssgn, syntax.OrBoolAssgn, syntax.XorBoolAssgn, syntax.PowAssgn:
		return true
	}
	return false
}

func arithmTest(op syntax.BinTestOperator) bool {
	switch op {
	case syntax.TsEql, syntax.TsNeq, syntax.TsLeq, syntax.TsGeq, syntax.TsLss, syntax.TsGtr:
		return true
	}
	return false
}

var arithmIdentRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// arithmTextNames: an arithmetic-test operand is a word mvdan/sh does not
// parse as arithmetic, so its text is scanned for any identifier that
// matters (conservatively: a read of the name counts too).
func arithmTextNames(e syntax.TestExpr, matters func(string) bool) bool {
	w, ok := e.(*syntax.Word)
	if !ok {
		return false
	}
	for _, id := range arithmIdentRe.FindAllString(WordToString(w), -1) {
		if matters(id) {
			return true
		}
	}
	return false
}

// callWritesParam: the pure-listed builtins that take a parameter NAME as an
// operand. read/mapfile/readarray/unset are read here too, for names other
// than the lookup parameters (bindsLookupParam covers those).
func callWritesParam(call *syntax.CallExpr, matters func(string) bool) bool {
	words := callWordsDequoted(call)
	if len(words) == 0 {
		return false
	}
	args := words[1:]
	switch words[0] {
	case "read", "mapfile", "readarray", "unset":
		for _, a := range args {
			if strings.ContainsAny(a, "$`") {
				return true // a name only known at run time
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if matters(lookupParamName(a)) {
				return true
			}
		}
	case "set":
		arrayName := false
		for _, a := range args {
			if a == "--" {
				break
			}
			if len(a) > 1 && (a[0] == '-' || a[0] == '+') {
				if strings.ContainsRune(a[1:], 'k') {
					return true // bash: NAME=value words anywhere become assignments
				}
				if strings.ContainsRune(a[1:], 'A') {
					arrayName = true // zsh: the next operand is an array name
				}
				continue
			}
			if a == "keyword" {
				return true // `set -o keyword` (the option name alone is harmless otherwise)
			}
			if arrayName {
				if matters(lookupParamName(a)) {
					return true
				}
				arrayName = false
			}
		}
	case "wait":
		named := false
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				if i := strings.IndexByte(a, 'p'); i > 0 {
					if rest := a[i+1:]; rest != "" && matters(lookupParamName(rest)) {
						return true
					}
					named = true
				}
				continue
			}
			if named && matters(lookupParamName(a)) {
				return true
			}
			named = false
		}
	}
	return false
}
