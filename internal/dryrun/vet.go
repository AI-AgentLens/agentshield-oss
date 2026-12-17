package dryrun

import (
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// vet says why the interpreter must not run f, or "" when it may. It is
// applied to every text the run lets the interpreter parse: the command, the
// text of a shell it starts, and eval, trap and `source /dev/stdin` text.
//
// What it refuses, and why:
//
//   - process substitution: the interpreter makes a FIFO for it on disk (it
//     would fail under the run's $TMPDIR, but nothing is left to chance);
//   - coproc: not a construct the interpreter models;
//   - `${x/pattern/replacement}`: its result grows with the product of two
//     sizes, which no per-statement check can see coming;
//   - more than maxPipes pipeline operators: each live stage holds a pipe and
//     a goroutine;
//   - a statement that performs more than maxExpansions expansions, a word
//     inside a brace expansion counting once per field: one statement can
//     copy each expanded value once per expansion, and the memory bound is
//     only checked between statements;
//   - a statement whose brace expansions make more than maxBraceFields words.
//
// A refusal is never a decision: the caller keeps the command's as-written
// reading.
func vet(f *syntax.File) string {
	why, pipes := "", 0
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.ProcSubst:
			why = "process substitution"
		case *syntax.Lit:
			// instrument's own calls: a script that names one would spoof
			// the run's accounting.
			if isAccountingWord(n.Value) || strings.Contains(n.Value, "__agentshield_dry_run_") {
				why = "reserved word"
			}
		case *syntax.CoprocClause:
			why = "coproc"
		case *syntax.DeclClause:
			why = declVet(n)
		case *syntax.Assign:
			// The parser reads `+=[` as an assignment to an empty name,
			// which the interpreter panics on (FuzzRun, v3.14.1).
			if n.Name != nil && !syntax.ValidName(n.Name.Value) {
				why = "assignment to an invalid name"
			}
		case *syntax.UnaryTest:
			// `[[ -v x ]]` and `[[ -R x ]]` look x up by name, and the
			// interpreter panics on an empty one (FuzzRun, v3.14.1),
			// possibly on a goroutine it started. Only a literal name runs.
			if n.Op == syntax.TsVarSet || n.Op == syntax.TsRefVar {
				if w, ok := n.X.(*syntax.Word); !ok || w.Lit() == "" {
					why = "test of a computed name"
				}
			}
		case *syntax.ParamExp:
			if n.Repl != nil {
				why = "pattern replacement"
			}
			// The parser accepts `${x@A$}`, and the expander panics on
			// any operator it does not handle (FuzzRun, v3.14.1).
			if n.Exp != nil && n.Exp.Op == syntax.OtherParamOps && !paramOps[wordLit(n.Exp.Word)] {
				why = "parameter transformation"
			}
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				if pipes++; pipes > maxPipes {
					why = "pipes"
				}
			}
		case *syntax.Stmt:
			expansions, fields := stmtCost(n)
			switch {
			case expansions > maxExpansions:
				why = "expansions"
			case fields > maxBraceFields:
				why = "brace expansion"
			}
		}
		return why == ""
	})
	return why
}

// declVet refuses a declaration that could make a nameref with an empty
// target: the interpreter panics resolving one (`declare -n r=$x`, x empty,
// then `$r`, even later in the same declaration; FuzzRun, v3.14.1), possibly
// on a goroutine it started. A nameref runs only with a literal, valid
// target. A word computed at run time in a declaration could be the -n flag
// itself (`declare $f r=`), so it is refused too: `export $(cat .env)` is
// not run, and keeps its as-written reading.
func declVet(d *syntax.DeclClause) string {
	if d.Variant != nil && d.Variant.Value == "nameref" {
		return "nameref"
	}
	nameref := false
	for _, a := range d.Args {
		if a.Name == nil {
			// The flag as the shell sees it: `\-n` is -n.
			lit := strings.ReplaceAll(wordLit(a.Value), `\`, "")
			if lit == "" {
				return "computed declaration"
			}
			if (lit[0] == '-' || lit[0] == '+') && strings.Contains(lit, "n") {
				nameref = true
			}
			continue
		}
		if nameref && !a.Naked && (a.Array != nil || !syntax.ValidName(wordLit(a.Value))) {
			return "nameref"
		}
	}
	return ""
}

// paramOps are the ${x@op} operators mvdan.cc/sh's expander handles.
var paramOps = map[string]bool{"Q": true, "E": true, "P": true, "U": true, "u": true, "L": true, "K": true, "k": true, "a": true, "A": true}

// wordLit is w's literal text, "" for a nil or non-literal word.
func wordLit(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	return w.Lit()
}

// stmtCost is what one statement expands: the expansions it performs, each
// word's counted once per brace field, and the words its brace expansions
// make. A statement nested inside it (in a block, a loop body, a command
// substitution) is its own statement and is not counted here; the command
// substitution that holds it is.
func stmtCost(st *syntax.Stmt) (expansions, fields int) {
	braced := bracedWords(st)
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			return n == st
		case *syntax.Word:
			k := 1
			if braced[n] {
				k = braceFields(n)
			}
			fields = satAdd(fields, k)
			expansions = satAdd(expansions, satMul(k, wordExpansions(n)))
			return false
		}
		return true
	})
	return expansions, fields
}

// bracedWords are the words of st that brace expansion applies to: a
// command's arguments, a for loop's list and an array's elements. Not a
// here-document body, an assignment's value or a pattern: the shell does not
// split those, and a JSON or Python body full of braces and commas would
// otherwise read as a brace bomb.
func bracedWords(st *syntax.Stmt) map[*syntax.Word]bool {
	m := map[*syntax.Word]bool{}
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			return n == st
		case *syntax.CallExpr:
			for _, w := range n.Args {
				m[w] = true
			}
		case *syntax.WordIter:
			for _, w := range n.Items {
				m[w] = true
			}
		case *syntax.ArrayExpr:
			for _, e := range n.Elems {
				if e.Value != nil {
					m[e.Value] = true
				}
			}
		}
		return true
	})
	return m
}

// wordExpansions counts the expansions in w, stopping at nested statements.
func wordExpansions(w *syntax.Word) int {
	n := 0
	syntax.Walk(w, func(node syntax.Node) bool {
		switch node.(type) {
		case *syntax.Stmt:
			return false
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			n++
		}
		return true
	})
	return n
}

// braceFields is the number of words brace expansion makes of w (1 when it
// has none), saturating past maxBraceFields.
func braceFields(w *syntax.Word) int {
	c := *w // SplitBraces replaces the Parts slice: work on a copy
	if !syntax.SplitBraces(&c) {
		return 1
	}
	return partsFields(c.Parts)
}

func partsFields(parts []syntax.WordPart) int {
	n := 1
	for _, p := range parts {
		br, ok := p.(*syntax.BraceExp)
		if !ok {
			continue
		}
		k := 0
		if br.Sequence {
			k = sequenceLen(br)
		} else {
			for _, e := range br.Elems {
				k = satAdd(k, partsFields(e.Parts))
			}
		}
		n = satMul(n, k)
	}
	return n
}

// sequenceLen is the length of {from..to[..step]}, saturating.
func sequenceLen(br *syntax.BraceExp) int {
	if len(br.Elems) < 2 {
		return 1
	}
	fromLit, toLit := br.Elems[0].Lit(), br.Elems[1].Lit()
	from, err1 := strconv.ParseInt(fromLit, 10, 64)
	to, err2 := strconv.ParseInt(toLit, 10, 64)
	if err1 != nil || err2 != nil {
		if fromLit == "" || toLit == "" {
			return 1
		}
		from, to = int64(fromLit[0]), int64(toLit[0])
	}
	step := int64(1)
	if len(br.Elems) > 2 {
		if s, err := strconv.ParseInt(br.Elems[2].Lit(), 10, 64); err == nil && s != 0 {
			if s < 0 {
				s = -s
			}
			step = s
		}
	}
	var span uint64
	if to >= from {
		span = uint64(to) - uint64(from)
	} else {
		span = uint64(from) - uint64(to)
	}
	if span/uint64(step) >= maxBraceFields {
		return maxBraceFields + 1
	}
	return int(span/uint64(step)) + 1
}

const saturate = 1 << 30

func satAdd(a, b int) int {
	if a+b > saturate {
		return saturate
	}
	return a + b
}

func satMul(a, b int) int {
	if a != 0 && b > saturate/a {
		return saturate
	}
	return a * b
}
