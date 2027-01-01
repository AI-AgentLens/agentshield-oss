package shellparse

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The two questions grepNeedleSpan asks about the words of a search (#5371).
// Both list the forms that are safe. A form nobody thought of is refused, and
// refusing keeps every rule reading the word, so it can only raise a decision.

// isOneInertWord reports whether the shell hands w on as exactly one word and
// runs nothing for it. The safe forms are plain text without a wildcard or a
// brace list, quoted text, and a quoted variable (see isOneWordParam). An
// unquoted variable is not one of them: bash splits it at its spaces, and the
// second word is then a file the search opens.
func isOneInertWord(w *syntax.Word) bool {
	bracket, quoted := false, false
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if litHasGlob(p.Value) {
				return false
			}
			bracket = bracket || strings.Contains(p.Value, "[")
		case *syntax.SglQuoted:
			quoted = true
		case *syntax.DblQuoted:
			quoted = true
			if !quotedPartsAreOneWord(p.Parts) {
				return false
			}
		default:
			return false
		}
	}
	// `PATH["-b"]` is a wildcard whose bracket no single literal closes.
	return !(bracket && quoted) && !hasBraceList(w)
}

// quotedPartsAreOneWord is isOneInertWord for the inside of double quotes.
func quotedPartsAreOneWord(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
		case *syntax.ParamExp:
			if !isOneWordParam(p) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isOneWordParam reports whether a double-quoted p stays one word and runs
// nothing: a plain variable, with at most one operator whose text is static
// (`${x:-default}`, `${f%.md}`). `$@` and `${a[@]}` become many words, and
// `${x:-$(cmd)}` runs cmd.
func isOneWordParam(p *syntax.ParamExp) bool {
	if p.Param == nil || p.Param.Value == "@" || p.Param.Value == "*" ||
		p.Excl || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Names != 0 ||
		p.Flags != nil || p.NestedParam != nil || len(p.Modifiers) > 0 || // zsh
		p.Split != 0 || p.GlobSubst != 0 || p.RcExpand != 0 {
		return false
	}
	return p.Exp == nil || p.Exp.Word == nil || len(p.Exp.Word.Parts) == 0 || staticWord(p.Exp.Word) != ""
}

// hasBraceList reports whether bash or zsh may expand w as a brace list:
// `{a,b}` or `{1..3}`. A regex's `x{2}` is none.
func hasBraceList(w *syntax.Word) bool {
	var lits strings.Builder
	for _, part := range w.Parts {
		if lit, ok := part.(*syntax.Lit); ok {
			lits.WriteString(lit.Value)
		}
	}
	_, after, open := strings.Cut(lits.String(), "{")
	return open && (strings.Contains(after, ",") || strings.Contains(after, ".."))
}

// mayHideDash reports whether a word that is not spelled as an option can still
// reach the program as one: `\-e`, `$'\x2de'`, `{-e,x}`, `""-e`, `$x-e`,
// `${x:--e}`. A search with such a word may read its other operands as files.
//
// A word that is only a variable or a substitution ("$f", $(git ls-files))
// stays an operand, the reading laterPatternOption documents.
func mayHideDash(w *syntax.Word) bool {
	if hasBraceList(w) {
		if t := staticWord(w); t != "" {
			return strings.HasPrefix(t, "-") || strings.HasPrefix(t, `\`) || strings.HasPrefix(t, "{") &&
				(strings.Contains(t, "-") || strings.Contains(t, `\`))
		}
		lit, ok := w.Parts[0].(*syntax.Lit)
		return !ok || strings.HasPrefix(lit.Value, "{") // `src/{$a,b}` starts with src
	}
	dash, _ := partsMayStartWithDash(w.Parts)
	return dash
}

// partsMayStartWithDash reads parts from the left until one settles the first
// character. known is false when every part may be empty.
func partsMayStartWithDash(parts []syntax.WordPart) (dash, known bool) {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			switch {
			case p.Value == "":
				continue
			case p.Value[0] == '\\':
				return len(p.Value) == 1 || p.Value[1] == '-' || p.Value[1] == '\n', true
			}
			return p.Value[0] == '-', true
		case *syntax.SglQuoted:
			if p.Value == "" {
				continue
			}
			return p.Value[0] == '-' || p.Dollar && escapeMayBeDash(p.Value), true
		case *syntax.DblQuoted:
			if d, k := partsMayStartWithDash(p.Parts); k {
				return d, true
			}
		case *syntax.ParamExp:
			if paramMayStartWithDash(p) {
				return true, true
			}
		default:
			return false, true
		}
	}
	return false, false
}

// escapeMayBeDash reports whether v, the inside of `$'…'`, starts with an escape
// that may decode to a dash. The safe ones are the letter escapes (`\t`) and a
// two-digit `\x` other than 2d, as in a search for one byte.
func escapeMayBeDash(v string) bool {
	if v[0] != '\\' {
		return false
	}
	if len(v) > 1 && strings.IndexByte(`abefnrtv'"\`, v[1]) >= 0 {
		return false
	}
	const hex = "0123456789abcdefABCDEF"
	return len(v) < 4 || v[1] != 'x' || strings.IndexByte(hex, v[2]) < 0 ||
		strings.IndexByte(hex, v[3]) < 0 || strings.EqualFold(v[2:4], "2d")
}

// paramMayStartWithDash reports whether the text written inside p can give its
// value a leading dash. What the variable itself holds is not known here.
func paramMayStartWithDash(p *syntax.ParamExp) bool {
	spelled := func(w *syntax.Word) bool {
		if w == nil || len(w.Parts) == 0 {
			return false
		}
		t := staticWord(w)
		return t == "" || t[0] == '-' || t[0] == '\\'
	}
	if p.Repl != nil {
		return spelled(p.Repl.With)
	}
	if p.Exp == nil {
		return false
	}
	switch p.Exp.Op {
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix:
		return false
	}
	return spelled(p.Exp.Word)
}
