package shellparse

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ZshDivergentReading returns a bash-parseable text for the zsh spellings
// that the bash parser ACCEPTS with a different meaning and that make a
// variable or a lookup the command zsh runs (#5377, #5378; ADR-014). It
// returns "" when command holds none of them, or when no bash-parseable text
// can be derived.
//
// zshReading is shellparse.ZshReading(command), which the caller has already
// computed: for a command the bash parser rejects, the edits below are made
// on that reading's text, so a zsh-only no-op statement next to one of these
// spellings (`: ${(U)HOME}; $commands[rm] …`) cannot hide it. For a command
// the bash parser accepts, they are made on the command as written. That is
// the difference from ZshReading, whose trigger is the bash parse failure:
// every spelling here parses as bash, so that trigger never fires on them.
//
// # The spellings
//
// On a stock Mac the Bash tool runs commands through /bin/zsh 5.9. Each edit
// writes a zsh expansion as the bash expansion that names the same words:
//
//   - `$commands[NAME]` and `${commands[NAME]}`, NAME a plain literal, are
//     written NAME. zsh/parameter (loaded by default) maps each command name
//     to its path, so the expansion runs the program NAME, as EQUALS `=NAME`
//     does (#4597). bash reads `$commands` plus a literal `[NAME]`. A quoted
//     or expanded subscript is left as written: zsh does not remove quotes
//     in this subscript (`$commands["ls"]` is empty), and an expansion's
//     value is not known here. Inside double quotes the result stays quoted
//     (`"rm"`), which is the one word zsh makes of the path.
//   - The unbraced flags `$=x`, `$~x` and `$^x` are written `$x`. zsh splits
//     `$=x` into words (how zsh code runs a command held in a string, since a
//     plain `$x` is not split), `$~x` globs the value and `$^x` expands it
//     element by element; bash reads a literal `$` and `=x`. Unquoted `$x` in
//     bash splits and globs, which is at least what zsh does with the value.
//     `"$=x"` still splits in zsh, so inside double quotes it is written
//     `"$x"`, closing and reopening the quotes around an unquoted expansion.
//     The braced twins (`${=x}`) are bash parse errors that ZshReading
//     already reads.
//   - An unquoted `$x` or `${x}` whose latest assignment written before it
//     is an array literal (`x=(rm -rf /)`, `x+=(…)`) is written
//     `"${x[@]}"`. zsh expands an unquoted array to all of its elements;
//     bash to element 0. A plain `x=value` written in between makes x a
//     scalar again in zsh (`a=(1 2); a=3` is a scalar), so it ends the
//     reading; `x+=value`, `x[i]=v` and a declaration with no value leave
//     an array an array. An expansion in double quotes (zsh joins the
//     elements into one word), in a heredoc body, or in arithmetic or a
//     subscript, is left as written.
//
// # The guarantee lives with the caller
//
// Like ZshReading, this is a SECOND reading, never a replacement:
// policy.Engine.EvaluateZshReading evaluates the command as written (and its
// ZshReading, when there is one) exactly as before, and keeps this reading
// only when strictly more restrictive, with no tie rule. Because this reading
// is made on text the bash parser accepts, its worst cost is an extra BLOCK
// on a bash command that wrote a literal `$=`/`$~`/`$^`, a `$commands[…]`
// lookup bash cannot make, or an array expanded unquoted that bash cuts to
// element 0.
//
// # What it does not reach
//
//   - Arrays made any other way: `typeset -a`, `set -A`, `read -A`, `${(s: :)…}`
//     in an assignment that is not an array literal, a function's array.
//   - Unbraced subscripts of other arrays (`$x[1]`), and `$commands[$n]`.
//   - Any of these inside a carrier's quoted payload (`zsh -c '…'`), the same
//     limit ZshReading has.
//   - Control flow: "latest assignment written before" is text order, not
//     execution order.
//
// A panic anywhere means there is no reading.
func ZshDivergentReading(command, zshReading string) (reading string) {
	commandIn, zshReadingIn := command, zshReading
	defer func() {
		if p := recover(); p != nil {
			rethrowChainBound(p)
			reading = ""
		}
	}()
	if !ZshDivergentCandidate(command) {
		return ""
	}
	// A lookup the bash parser rejects (`${commands[mkfs.ext4]}`: bash
	// reads the subscript as arithmetic) makes ZshReading write its whole
	// statement `:`. So the lookups are written first, on the command as
	// written, and the zsh reading is made again on that text.
	if !parsesAsBash(command) {
		file := parseZshFile(command)
		if file == nil {
			// With a ZshReading (made from the backslash fold), its text is
			// edited below; without one, only a leading lookup is read.
			if zshReading == "" {
				return zshLeadingLookupText(command)
			}
		} else if lookups := zshCommandsLookupEdits(command, file); len(lookups) > 0 {
			command = applyZshEdits(command, lookups, 0)
			zshReading = ZshReading(command)
			if zshReading == "" && !bashReads(command) {
				return ""
			}
			if zshReading == "" {
				zshReading = command
			}
		}
	}
	src := zshReading
	if src == "" {
		src = command
	}
	if zshReading == "" && !parsesAsBash(command) {
		// The bash parser rejects it and ZshReading made nothing of it:
		// there is no bash text to edit.
		return ""
	}
	out := src
	if file := parseZshFile(src); file != nil {
		if edits := zshDivergentEdits(src, file); len(edits) > 0 {
			out = applyZshEdits(src, edits, 0)
		}
	}
	if out == zshReadingIn || out == commandIn || !bashReads(out) {
		return ""
	}
	return out
}

// zshLeadingLookupRe is a `$commands[NAME]` or `${commands[NAME]}` lookup
// that starts the text, followed by a word boundary.
var zshLeadingLookupRe = regexp.MustCompile(`^(\s*)\$(?:\{commands\[([^\]]+)\]\}|commands\[([^\]]+)\])(?:$|[ \t;|&<>])`)

// zshLeadingLookupText is the text reading of a command neither parser
// accepts (a heredoc with no body, for one) that starts with a lookup: the
// lookup is written as its NAME, and the rest is left to the stages that
// read an unparsed command. Only the leading word, where no quote can be
// open before it.
func zshLeadingLookupText(command string) string {
	m := zshLeadingLookupRe.FindStringSubmatchIndex(command)
	if m == nil {
		return ""
	}
	nameStart, nameEnd := m[4], m[5]
	if nameStart < 0 {
		nameStart, nameEnd = m[6], m[7]
	}
	name := command[nameStart:nameEnd]
	if strings.ContainsAny(name, equalsNameStop) {
		return ""
	}
	dollar := m[3]
	end := nameEnd + 1 // `]`
	if command[dollar+1] == '{' {
		end++ // `}`
	}
	return command[:dollar] + name + command[end:]
}

// ZshDivergentCandidate is the cheap text test in front of the zsh parse:
// every spelling ZshDivergentReading reads contains one of these, in the
// command as written and in its ZshReading alike.
func ZshDivergentCandidate(s string) bool {
	return strings.Contains(s, "commands[") ||
		strings.Contains(s, "$=") || strings.Contains(s, "$~") || strings.Contains(s, "$^") ||
		strings.Contains(s, "=(")
}

// zshArrayAssign is one assignment to a name, in text order: whether it
// leaves the name an array.
type zshArrayAssign struct {
	offset int
	array  bool
}

func zshDivergentEdits(src string, file *syntax.File) []zshEdit {
	quoted := map[*syntax.ParamExp]bool{} // a direct part of "…"
	skip := map[*syntax.ParamExp]bool{}   // heredoc body, arithmetic, subscript
	assigns := map[string][]zshArrayAssign{}
	var params []*syntax.ParamExp

	markAll := func(n syntax.Node) {
		if n == nil {
			return
		}
		syntax.Walk(n, func(m syntax.Node) bool {
			if pe, ok := m.(*syntax.ParamExp); ok {
				skip[pe] = true
			}
			return true
		})
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.DblQuoted:
			for _, p := range x.Parts {
				if pe, ok := p.(*syntax.ParamExp); ok {
					quoted[pe] = true
				}
			}
		case *syntax.Redirect:
			if x.Hdoc != nil {
				for _, p := range x.Hdoc.Parts {
					if pe, ok := p.(*syntax.ParamExp); ok {
						skip[pe] = true
					}
				}
			}
		case *syntax.ArithmExp:
			markAll(x)
		case *syntax.ArithmCmd:
			markAll(x)
		case *syntax.LetClause:
			markAll(x)
		case *syntax.CStyleLoop:
			markAll(x.Init)
			markAll(x.Cond)
			markAll(x.Post)
		case *syntax.Assign:
			if x.Name != nil {
				markAll(x.Index)
				switch {
				case x.Array != nil:
					assigns[x.Name.Value] = append(assigns[x.Name.Value], zshArrayAssign{zshOffset(x.Pos()), true})
				case x.Index == nil && !x.Append && !x.Naked:
					assigns[x.Name.Value] = append(assigns[x.Name.Value], zshArrayAssign{zshOffset(x.Pos()), false})
				}
			}
		case *syntax.WordIter:
			if x.Name != nil {
				assigns[x.Name.Value] = append(assigns[x.Name.Value], zshArrayAssign{zshOffset(x.Name.Pos()), false})
			}
		case *syntax.ParamExp:
			markAll(x.Index)
			if x.Slice != nil {
				markAll(x.Slice.Offset)
				markAll(x.Slice.Length)
			}
			params = append(params, x)
		}
		return true
	})

	isArray := func(name string, at int) bool {
		latest := -1
		array := false
		for _, a := range assigns[name] {
			if a.offset >= 0 && a.offset < at && a.offset > latest {
				latest, array = a.offset, a.array
			}
		}
		return array
	}

	var edits []zshEdit
	for _, pe := range params {
		if pe.Param == nil || skip[pe] {
			continue
		}
		start := zshOffset(pe.Pos())
		if start < 0 || start >= len(src) || src[start] != '$' {
			continue
		}
		name := pe.Param.Value
		if name == "commands" {
			if e, ok := zshCommandsLookupEdit(src, pe, start); ok {
				edits = append(edits, e)
			}
			continue
		}
		flags := pe.Split == syntax.OptOn || pe.GlobSubst == syntax.OptOn || pe.RcExpand == syntax.OptOn
		if !zshNoOperators(pe) || pe.Index != nil {
			continue
		}
		var end int
		if pe.Short {
			end = zshShortParamEnd(src, start, name)
		} else {
			end = zshOffset(pe.End())
		}
		if end < 0 || end > len(src) {
			continue
		}
		switch {
		case !quoted[pe] && isArray(name, start):
			edits = append(edits, zshEdit{start, end, `"${` + name + `[@]}"`})
		case flags && pe.Short && quoted[pe] && pe.Split == syntax.OptOn:
			// Close the quotes around an unquoted expansion: zsh splits
			// `"$=x"` too.
			edits = append(edits, zshEdit{start, end, `"$` + name + `"`})
		case flags && pe.Short:
			edits = append(edits, zshEdit{start, end, "$" + name})
		}
	}
	return edits
}

// zshCommandsLookupEdits is every `$commands[NAME]` lookup's edit in file.
func zshCommandsLookupEdits(src string, file *syntax.File) []zshEdit {
	var edits []zshEdit
	syntax.Walk(file, func(n syntax.Node) bool {
		pe, ok := n.(*syntax.ParamExp)
		if !ok || pe.Param == nil || pe.Param.Value != "commands" {
			return true
		}
		start := zshOffset(pe.Pos())
		if start < 0 || start >= len(src) || src[start] != '$' {
			return true
		}
		if e, ok := zshCommandsLookupEdit(src, pe, start); ok {
			edits = append(edits, e)
		}
		return true
	})
	return edits
}

// zshNoOperators reports a parameter expansion with no operator besides the
// zsh option prefixes and a subscript.
func zshNoOperators(pe *syntax.ParamExp) bool {
	return pe.Flags == nil && !pe.Excl && !pe.Length && !pe.Width && !pe.IsSet &&
		pe.NestedParam == nil && len(pe.Modifiers) == 0 && pe.Slice == nil &&
		pe.Repl == nil && pe.Names == 0 && pe.Exp == nil
}

// zshShortParamEnd is where an unbraced `$` + option prefixes + NAME ends in
// src, or -1. Read from the text: the pinned parser's end position for an
// unbraced expansion with a `=` prefix is one byte short.
func zshShortParamEnd(src string, start int, name string) int {
	i := start + 1
	for i < len(src) && (src[i] == '=' || src[i] == '~' || src[i] == '^') {
		i++
	}
	if !strings.HasPrefix(src[i:], name) {
		return -1
	}
	return i + len(name)
}

// zshCommandsLookupEdit writes `$commands[NAME]` / `${commands[NAME]}` as
// NAME, for a NAME that is one plain literal naming a static command.
func zshCommandsLookupEdit(src string, pe *syntax.ParamExp, start int) (zshEdit, bool) {
	if !zshNoOperators(pe) || pe.Split != syntax.OptUnset || pe.GlobSubst != syntax.OptUnset || pe.RcExpand != syntax.OptUnset {
		return zshEdit{}, false
	}
	if pe.Index == nil {
		return zshEdit{}, false
	}
	end := zshOffset(pe.End())
	if end <= start || end > len(src) {
		return zshEdit{}, false
	}
	// The subscript is read from the source, not the node: the parser reads
	// it as arithmetic, so `git-lfs` or `python3.11` is an expression there.
	// The source must be the lookup itself, with no option prefix.
	open, closing := "$commands[", "]"
	if !pe.Short {
		open, closing = "${commands[", "]}"
	}
	text := src[start:end]
	if !strings.HasPrefix(text, open) || !strings.HasSuffix(text, closing) || len(text) <= len(open)+len(closing) {
		return zshEdit{}, false
	}
	name := text[len(open) : len(text)-len(closing)]
	if strings.ContainsAny(name, equalsNameStop) {
		return zshEdit{}, false
	}
	return zshEdit{start, end, name}, true
}
