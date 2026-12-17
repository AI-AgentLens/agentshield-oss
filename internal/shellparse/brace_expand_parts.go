package shellparse

import (
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// maxCrossPartGroups bounds how many groups ExpandBracesAcrossParts collects
// before it stops scanning, so a command made of thousands of groups costs a
// bounded amount. Only the first maxBraceGroups are resolved.
const maxCrossPartGroups = 64

// ExpandBracesAcrossParts returns the alternatives for the unquoted brace
// groups ExpandBraces cannot see: a group whose braces and commas are
// unquoted, but whose items hold a quoted part or an expansion (#5413).
//
// ExpandBraces scans one literal word part at a time. `cat ~/.{ssh,' '}/id_rsa`
// parses as three parts, `~/.{ssh,`, the single-quoted `' '`, and `}/id_rsa`,
// so no part holds the whole group, and the key read was decided ALLOW.
// Removing the quotes first does not help when the quoted text is a space, a
// newline or an operator: unquoted, it splits the word, so the dequoted form
// has no group either.
//
// bash 3.2, bash 5.3 and zsh 5.9 all expand such a group (checked
// 2026-12-16). The braces and commas must be unquoted and unescaped; an item
// may hold quoted text, $x, ${x}, $( ), backticks or $(( )), and a comma or
// brace inside one of those is not a delimiter. This scans each word with
// that rule.
//
// It is additive by construction. ExpandBraces is unchanged, and this returns
// alternatives only for groups that do not lie inside one literal part, which
// are the groups ExpandBraces misses. An item keeps its source text, quotes
// included; the caller's dequoted and IFS-normalized forms remove them.
//
// A heredoc body is not scanned. A shell never brace-expands one, a body fed
// to a shell is re-read as code by InlineCodeFragments, and the caller scans
// those fragments too. Scanning the body would also turn JSON holding a $VAR
// into a group, each of whose alternatives is a full copy of a long script
// (#5389). Command substitutions inside a body are still scanned: they run.
//
// The bounds are ExpandBraces': at most maxBraceGroups groups, at most
// maxBraceAlternatives alternatives. Returns nil when there is no such group,
// or when parsing fails.
func ExpandBracesAcrossParts(command string) []string {
	if !strings.Contains(command, "{") || !strings.Contains(command, ",") {
		return nil
	}
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return nil
	}

	hdocBodies := map[*syntax.Word]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if r, ok := node.(*syntax.Redirect); ok && r.Hdoc != nil {
			hdocBodies[r.Hdoc] = true
		}
		return true
	})

	var groups []braceGroup
	syntax.Walk(file, func(node syntax.Node) bool {
		if len(groups) >= maxCrossPartGroups {
			return false
		}
		w, ok := node.(*syntax.Word)
		if !ok || hdocBodies[w] || len(w.Parts) < 2 {
			return true
		}
		groups = append(groups, crossPartGroups(command, w)...)
		return true
	})
	if len(groups) == 0 {
		return nil
	}

	// A group in a word nested inside another group's item (a command
	// substitution inside the item) overlaps that group. Keep the inner
	// one: substituting both at once would splice text into text, and the
	// inner group is the one naming a path the nested command reads.
	sort.Slice(groups, func(i, j int) bool { return groups[i].start < groups[j].start })
	kept := groups[:0]
	for _, g := range groups {
		if n := len(kept); n > 0 && g.start < kept[n-1].end {
			kept[n-1] = g
			continue
		}
		kept = append(kept, g)
	}
	if len(kept) > maxBraceGroups {
		kept = kept[:maxBraceGroups]
	}
	return braceAlternatives(command, kept)
}

// crossPartGroups returns the brace groups of one word whose span is not
// inside a single literal part. A brace or comma counts as a delimiter only
// in a literal part and only when no backslash escapes it. Groups do not
// nest: a later unquoted "{" restarts the group, as braceGroupRe's `[^{},]`
// does in ExpandBraces. Every item must be non-empty, as there.
func crossPartGroups(command string, w *syntax.Word) []braceGroup {
	ws, we := int(w.Pos().Offset()), int(w.End().Offset())
	if ws < 0 || we > len(command) || ws >= we {
		return nil
	}
	n := we - ws
	delim := make([]bool, n)
	litPart := make([]int, n) // index+1 of the literal part holding each byte, 0 for none
	for pi, part := range w.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			continue
		}
		ls, le := int(lit.Pos().Offset()), int(lit.End().Offset())
		if ls < ws || le > we || ls >= le {
			continue
		}
		for i := ls; i < le; i++ {
			litPart[i-ws] = pi + 1
			switch command[i] {
			case '\\':
				if i+1 < le {
					litPart[i+1-ws] = pi + 1
				}
				i++
			case '{', ',', '}':
				delim[i-ws] = true
			}
		}
	}

	var out []braceGroup
	open := -1
	var commas []int
	for i := 0; i < n; i++ {
		if !delim[i] {
			continue
		}
		switch command[ws+i] {
		case '{':
			open, commas = i, nil
		case ',':
			if open >= 0 {
				commas = append(commas, i)
			}
		case '}':
			if open >= 0 && len(commas) > 0 && litPart[open] != litPart[i] {
				if g, ok := groupFromDelims(command, ws, open, commas, i); ok {
					out = append(out, g)
				}
			}
			open, commas = -1, nil
		}
	}
	return out
}

// groupFromDelims builds the group between the "{" at open and the "}" at
// close (offsets relative to ws), split at commas. Reports false when an item
// is empty.
func groupFromDelims(command string, ws, open int, commas []int, close int) (braceGroup, bool) {
	cuts := append(append([]int{open}, commas...), close)
	items := make([]string, 0, len(cuts)-1)
	for k := 0; k+1 < len(cuts); k++ {
		a, b := ws+cuts[k]+1, ws+cuts[k+1]
		if a >= b {
			return braceGroup{}, false
		}
		items = append(items, command[a:b])
	}
	return braceGroup{start: ws + open, end: ws + close + 1, items: items}, true
}
