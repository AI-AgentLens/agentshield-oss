package shellparse

import (
	"regexp"
	"sort"
	"strings"
	"unicode"

	"mvdan.cc/sh/v3/syntax"
)

// ResolveGlobGroups returns alternatives of command in which each glob group
// around literal text is replaced by that text, one alternative per branch
// (#5416).
//
// A glob group matches its branches' text against the filesystem, so
// `cat ~/.(ssh)/id_rsa` in zsh and `cat ~/.@(ssh)/id_rsa` in bash with
// extglob read the private key, while no rule reads either spelling. On main
// the bash spelling decided ALLOW (the parser reads `@(ssh)` as an extglob,
// and cat is read-only) and the zsh one AUDIT naming no rule. zsh is the
// shell Claude Code runs on macOS.
//
// Two spellings, each read by the parser that knows it:
//   - bash extglob `@(x)`, `+(x)`, `?(x)`, `*(x)`: the bash parser's ExtGlob
//     part. Each matches x. `!(x)` matches everything but x and is skipped.
//   - zsh `(x)` inside a word: the zsh parser's literal part that starts the
//     group. An extglob operator just before it (`@(x)` in zsh with
//     KSH_GLOB) is dropped with the group, as bash does.
//
// A branch is split at a top-level `|`. A brace group inside a branch is
// expanded first, as the shell does (brace expansion precedes globbing), so
// `/etc/@({shadow,<NL>zz})` reads /etc/shadow: the group's parentheses keep
// the newline inside the word.
//
// Only groups that read as path text are resolved: no whitespace, no nested
// group, no `#` flag (`(#i)`), and every branch non-empty. A zsh group must
// sit inside a word with other text (`~/.(ssh)/`), not stand alone. Heredoc
// bodies are not scanned (a body fed to a shell is re-read by
// InlineCodeFragments, and the caller scans those fragments).
//
// It is additive: every alternative is one more text for the rules to read.
// Bounds as ExpandBraces': four groups, 64 alternatives. Returns nil when
// there is no such group, or when neither parser reads the command.
func ResolveGlobGroups(command string) []string {
	if !mayHaveGlobGroup(command) {
		return nil
	}
	var groups []braceGroup
	if file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash)); err == nil {
		groups = append(groups, globGroupsIn(command, file, false)...)
	}
	if file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangZsh)); err == nil {
		groups = append(groups, globGroupsIn(command, file, true)...)
	}
	if len(groups) == 0 {
		return nil
	}
	// The two parsers can find the same group (`@(x)`); a group inside
	// another's branch cannot occur (nested groups are skipped).
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].start != groups[j].start {
			return groups[i].start < groups[j].start
		}
		return groups[i].end < groups[j].end
	})
	kept := groups[:0]
	for _, g := range groups {
		if n := len(kept); n > 0 && g.start < kept[n-1].end {
			continue
		}
		kept = append(kept, g)
	}
	if len(kept) > maxBraceGroups {
		kept = kept[:maxBraceGroups]
	}
	return braceAlternatives(command, kept)
}

// mayHaveGlobGroup reports whether some "(" directly follows a byte that can
// end a word, so that it could open a group glued to path text. A "(" after
// a blank, "$", "<", ">", "=", an operator or another parenthesis opens a
// substitution, an array, a subshell or arithmetic, and is never resolved:
// most commands carrying only `$( )` skip both parses. A quote can end a
// word: zsh globs `.'k'(k)` as `.kk`.
func mayHaveGlobGroup(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != '(' {
			continue
		}
		switch s[i-1] {
		case ' ', '\t', '\n', '$', '<', '>', '=', ';', '&', '|', '(', ')', '`':
			continue
		}
		return true
	}
	return false
}

// extGlobOps are the bash extglob operators whose group matches its text.
var extGlobOps = map[syntax.GlobOperator]bool{
	syntax.GlobOne:        true, // @(x)
	syntax.GlobOneOrMore:  true, // +(x)
	syntax.GlobZeroOrOne:  true, // ?(x)
	syntax.GlobZeroOrMore: true, // *(x)
}

// globGroupsIn collects the resolvable glob groups of one parse.
func globGroupsIn(command string, file *syntax.File, zsh bool) []braceGroup {
	hdocBodies := map[*syntax.Word]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if r, ok := node.(*syntax.Redirect); ok && r.Hdoc != nil {
			hdocBodies[r.Hdoc] = true
		}
		return true
	})
	var out []braceGroup
	syntax.Walk(file, func(node syntax.Node) bool {
		w, ok := node.(*syntax.Word)
		if !ok || hdocBodies[w] {
			return true
		}
		for i, part := range w.Parts {
			start, end := int(part.Pos().Offset()), int(part.End().Offset())
			if start < 0 || end > len(command) || start+2 > end {
				continue
			}
			var inner string
			switch p := part.(type) {
			case *syntax.ExtGlob:
				if zsh || !extGlobOps[p.Op] {
					continue
				}
				// The part's text is the operator, "(", the pattern, ")".
				text := command[start:end]
				open := strings.IndexByte(text, '(')
				if open < 0 || text[len(text)-1] != ')' {
					continue
				}
				inner = text[open+1 : len(text)-1]
			case *syntax.Lit:
				text := command[start:end]
				if !zsh || len(w.Parts) < 2 || text[0] != '(' || text[len(text)-1] != ')' {
					continue
				}
				inner = text[1 : len(text)-1]
				// An extglob operator ending the previous literal part goes
				// with the group (bash, and zsh with KSH_GLOB); `!(x)` is a
				// negation and is skipped.
				if i > 0 && start > 0 {
					if prev, ok := w.Parts[i-1].(*syntax.Lit); ok && int(prev.End().Offset()) == start {
						switch command[start-1] {
						case '!':
							continue
						case '@', '+', '?', '*':
							start--
						}
					}
				}
			default:
				continue
			}
			if items, ok := globGroupBranches(inner); ok {
				out = append(out, braceGroup{start: start, end: end, items: items})
			}
		}
		return true
	})
	return out
}

// braceInBranch is one non-nested brace group inside a glob branch; its
// items may hold a newline, which the group's parentheses keep in the word.
var braceInBranch = regexp.MustCompile(`\{[^{}]*,[^{}]*\}`)

// globGroupBranches splits a group's pattern into the texts it matches, or
// reports false when the group does not read as path text.
func globGroupBranches(inner string) ([]string, bool) {
	if inner == "" || inner[0] == '#' || strings.ContainsAny(inner, "()") {
		return nil, false
	}
	var out []string
	for _, b := range strings.Split(inner, "|") {
		if b == "" {
			return nil, false
		}
		// Brace expansion first, as the shell does it.
		subs := []string{b}
		if loc := braceInBranch.FindStringIndex(b); loc != nil {
			subs = subs[:0]
			for _, item := range strings.Split(b[loc[0]+1:loc[1]-1], ",") {
				if item != "" {
					subs = append(subs, b[:loc[0]]+item+b[loc[1]:])
				}
			}
		}
		for _, s := range subs {
			if strings.IndexFunc(s, unicode.IsSpace) >= 0 {
				continue // a newline item: the shell globs it, but it names no path
			}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}
