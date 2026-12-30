package shellparse

import (
	"fmt"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The nesting bound (#4788, #4784; Gary 2026-12-29: "stop a command nested
// deeper than 64 levels"). ADR-067.
//
// Readings print and walk each nested command again for every level above it,
// so their cost grows with the square of the depth: 6 KB of nested command
// substitutions passed the thin clients' 5 s timeout, and they then let the
// call run. The deepest real command on record nests 7 levels.
//
// The depth is read from the parser's own tree, right after a parse and before
// any reading sees the tree. Nothing here reads quoting: the byte counts below
// only decide whether the tree is worth measuring, and whether the text is
// safe to give to the parser, whose recursion takes stack per level too.

// MaxNesting is the most levels of commands, expansions and groups inside one
// another that AgentShield evaluates.
const MaxNesting = 64

// NestingRuleID is the rule id of the BLOCK a text past the bound gets
// (policy.Engine.EvaluatePastNesting). It is made in Go, not by a pack, so
// disable_rules does not reach it, and it names no taxonomy node: none
// describes nesting (ADR-067).
const NestingRuleID = "shell-nesting-too-deep"

// The parser itself overflows the stack on enough open levels. Measured
// 2026-12-30 (darwin/arm64, mvdan v3.14.1), smallest crash of any shape: over
// 100 000 levels for a bracket (`$(`, `$((`, an arithmetic paren, a
// subscript), over 200 000 for a keyword or an arithmetic operator. Real text
// is far below: at most 1 202 brackets and 1 471 of the rest in 6 512 audited
// commands, and 10 335 brackets in this repo's largest source file (847 KB).
const (
	maxBrackets  = 16384
	maxOperators = 65536
)

// brackets open a level. levelKeywords open one with no bracket, and each holds
// one of keywordLetters: single bytes are much cheaper to count, so the words
// are counted only when the letters pass a limit. A keyword can be spelled
// with a line continuation or a NUL inside it, which the parser drops, so
// keywordSplits are counted with the words.
var (
	brackets       = []string{"(", "{", "`", "["}
	levelKeywords  = []string{"if", "for", "while", "until", "select", "case", "time", "coproc", "function"}
	keywordLetters = []string{"f", "w", "u", "c", "m"}
	keywordSplits  = []string{"\\\n", "\\\r\n", "\x00"}
	// arithOperators nest one tree level per operator in an arithmetic chain.
	// `|` and `&` have the chain bound.
	arithOperators = []string{"+", "-", "*", "/", "%", "<", ">", "=", "!", "~", "^", "?", ":", ","}
)

func countAll(text string, of []string) int {
	n := 0
	for _, s := range of {
		n += strings.Count(text, s)
	}
	return n
}

// keywordsAtMost is an upper bound on the level keywords text can hold. It is
// a loose one when that is within room, all the caller needs to know.
func keywordsAtMost(text string, room int) int {
	if n := countAll(text, keywordLetters); n <= room {
		return n
	}
	return countAll(text, levelKeywords) + countAll(text, keywordSplits)
}

// mayNestPast reports whether text has the brackets and keywords for a tree
// more than limit deep: every level nestingLevel counts takes one.
func mayNestPast(text string, limit int) bool {
	n := countAll(text, brackets)
	return n > limit || n+keywordsAtMost(text, limit-n) > limit
}

// checkParseSafe refuses a text the parser could overflow the stack on.
func checkParseSafe(text string) *ChainTooLongError {
	if len(text) > maxBrackets && countAll(text, brackets) > maxBrackets {
		return &ChainTooLongError{Nesting: fmt.Sprintf("holds more than %d brackets, too many to read safely", maxBrackets)}
	}
	if len(text) <= maxOperators {
		return nil
	}
	if n := countAll(text, arithOperators); n+keywordsAtMost(text, maxOperators-n) > maxOperators {
		return &ChainTooLongError{Nesting: fmt.Sprintf("holds more than %d operators and shell keywords, too many to read safely", maxOperators)}
	}
	return nil
}

// checkNesting refuses a parsed text whose tree is more than MaxNesting deep.
func checkNesting(text string, file *syntax.File) *ChainTooLongError {
	if !mayNestPast(text, MaxNesting) || !nestsPast(file, MaxNesting) {
		return nil
	}
	return &ChainTooLongError{Nesting: fmt.Sprintf("nests commands or expansions more than %d levels deep", MaxNesting)}
}

// nestsPast reports whether some node of file lies inside more than limit
// levels. It stops at the first one, so it never walks a deep tree to its end.
func nestsPast(file *syntax.File, limit int) bool {
	depth, past := 0, false
	var opened []bool // for each node being walked, whether it is a level
	elif := map[*syntax.IfClause]bool{}
	syntax.Walk(file, func(n syntax.Node) bool {
		if past {
			return false
		}
		if n == nil {
			if opened[len(opened)-1] {
				depth--
			}
			opened = opened[:len(opened)-1]
			return true
		}
		level := nestingLevel(n)
		if c, ok := n.(*syntax.IfClause); ok {
			// An `elif` or `else` is held inside the `if`, but is its next
			// branch, not a level.
			level = !elif[c]
			if c.Else != nil {
				elif[c.Else] = true
			}
		}
		if level {
			depth++
		}
		if past = depth > limit; past {
			return false
		}
		opened = append(opened, level)
		return true
	})
	return past
}

// nestingLevel reports whether what n holds is one level deeper than n. A
// chain (`a | b`) and an operator (`1+1`) are not levels, however long, and
// neither is a plain `$x`.
func nestingLevel(n syntax.Node) bool {
	switch n := n.(type) {
	case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.Subshell, *syntax.Block,
		*syntax.IfClause, *syntax.WhileClause, *syntax.ForClause, *syntax.CaseClause,
		*syntax.TimeClause, *syntax.CoprocClause,
		*syntax.ArithmExp, *syntax.ArithmCmd, *syntax.ParenArithm, *syntax.ParenTest:
		return true
	case *syntax.ParamExp:
		return !n.Short || n.Index != nil
	case *syntax.FuncDecl:
		// `f() { …; }` is one level, its block.
		_, block := n.Body.Cmd.(*syntax.Block)
		return !block
	}
	return false
}

// RethrowNestingBound re-raises p when it is the nesting bound's panic. A
// recover that keeps an earlier result calls it first: a text past the bound
// decides the call.
func RethrowNestingBound(p any) {
	if e, ok := p.(*ChainTooLongError); ok && e.Nesting != "" {
		panic(e)
	}
}
