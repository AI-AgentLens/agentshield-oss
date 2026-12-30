package shellparse

import (
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// maxGroupWordListWords bounds the words one source word may expand to in
// GroupWordList. Past it, trailing groups of that word are left as written
// (rightmost first), as braceAlternatives drops them, so the leftmost group
// is always resolved.
const maxGroupWordListWords = 64

// GroupWordList returns command with every brace group whose item holds a
// quoted part or an expansion (`~/.{ssh,' '}/k`, `~/.{ssh,$x}/k`, the groups
// ExpandBracesAcrossParts finds, #5413) and every glob group around literal
// text (bash extglob `~/.@(ssh)/k`, zsh `~/.(ssh)/k`, the groups
// ResolveGlobGroups finds, #5416) rewritten into the word list the shell
// produces for that word: `cat ~/.{ssh,' '}/k` reads as
// `cat ~/.ssh/k ~/.' '/k`, and `cat ~/.@(ssh)/k` as `cat ~/.ssh/k` (#5433).
//
// It is the input of a second reading (policy.EvaluateGroupWordList), never
// a replacement for the text Parse gives the rules: NormalizeBraceWordList,
// which Parse applies, is unchanged (the #4540 lesson: a normalizer fix is
// additive only as a second reading). Every structural rule, the path check
// and the dataflow rules read the reading's own parse, so they see the
// path the shell reads.
//
// It adds no shell semantics of its own. The groups are exactly the ones
// the two text-alternative helpers already resolve, found by the same
// scanners (crossPartGroups, globGroupsIn); this only splices each group's
// items into copies of its word instead of into copies of the command. A
// word holding several groups expands to their product, left to right.
// A group of either kind that is not resolved there is not resolved here,
// and a literal-only group is left for Parse's own word-list rewrite to
// expand in the reading's parse.
//
// Returns "" when the command has no such group, or neither parser reads
// it. A command with no `{`+`,` and no `(` glued to word text pays a byte
// scan only.
func GroupWordList(command string) string {
	braces := strings.Contains(command, "{") && strings.Contains(command, ",")
	globs := mayHaveGlobGroup(command)
	if !braces && !globs {
		return ""
	}

	type word struct {
		start, end int
		groups     []braceGroup
	}
	var words []word
	add := func(ws, we int, gs []braceGroup) {
		if len(gs) == 0 {
			return
		}
		for i := range words {
			if words[i].start == ws && words[i].end == we {
				words[i].groups = append(words[i].groups, gs...)
				return
			}
		}
		words = append(words, word{ws, we, gs})
	}
	// innermost returns the smallest word span of file holding [s, e).
	innermost := func(spans [][2]int, s, e int) (int, int, bool) {
		best := -1
		for i, sp := range spans {
			if sp[0] <= s && e <= sp[1] && (best < 0 || sp[1]-sp[0] < spans[best][1]-spans[best][0]) {
				best = i
			}
		}
		if best < 0 {
			return 0, 0, false
		}
		return spans[best][0], spans[best][1], true
	}
	wordSpans := func(file *syntax.File) [][2]int {
		var out [][2]int
		syntax.Walk(file, func(node syntax.Node) bool {
			if w, ok := node.(*syntax.Word); ok {
				ws, we := int(w.Pos().Offset()), int(w.End().Offset())
				if ws >= 0 && we <= len(command) && ws < we {
					out = append(out, [2]int{ws, we})
				}
			}
			return true
		})
		return out
	}

	if bash, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash)); err == nil {
		if braces {
			hdocBodies := map[*syntax.Word]bool{}
			syntax.Walk(bash, func(node syntax.Node) bool {
				if r, ok := node.(*syntax.Redirect); ok && r.Hdoc != nil {
					hdocBodies[r.Hdoc] = true
				}
				return true
			})
			n := 0
			syntax.Walk(bash, func(node syntax.Node) bool {
				if n >= maxCrossPartGroups {
					return false
				}
				w, ok := node.(*syntax.Word)
				if !ok || hdocBodies[w] || len(w.Parts) < 2 {
					return true
				}
				gs := crossPartGroups(command, w)
				n += len(gs)
				add(int(w.Pos().Offset()), int(w.End().Offset()), gs)
				return true
			})
		}
		if globs {
			spans := wordSpans(bash)
			for _, g := range globGroupsIn(command, bash, false) {
				if ws, we, ok := innermost(spans, g.start, g.end); ok {
					add(ws, we, []braceGroup{g})
				}
			}
		}
	}
	if globs {
		if zsh, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangZsh)); err == nil {
			spans := wordSpans(zsh)
			for _, g := range globGroupsIn(command, zsh, true) {
				if ws, we, ok := innermost(spans, g.start, g.end); ok {
					add(ws, we, []braceGroup{g})
				}
			}
		}
	}
	if len(words) == 0 {
		return ""
	}

	// A word nested inside another's group item (a command substitution in
	// the item) overlaps it. Keep the inner one, as ExpandBracesAcrossParts
	// does: splicing both would put text into text, and the inner word is
	// the one naming a path the nested command reads.
	sort.Slice(words, func(i, j int) bool {
		if words[i].start != words[j].start {
			return words[i].start < words[j].start
		}
		return words[i].end > words[j].end
	})
	kept := words[:0]
	for _, w := range words {
		if n := len(kept); n > 0 && w.start < kept[n-1].end {
			if w.end <= kept[n-1].end {
				kept[n-1] = w // nested: the inner word wins
			}
			continue // partial overlap (two parsers disagree): keep the first
		}
		kept = append(kept, w)
	}
	if len(kept) > maxBraceWordListWords {
		kept = kept[:maxBraceWordListWords]
	}

	var sb strings.Builder
	last := 0
	for _, w := range kept {
		list, ok := wordList(command, w.start, w.end, w.groups)
		if !ok {
			continue
		}
		sb.WriteString(command[last:w.start])
		sb.WriteString(list)
		last = w.end
	}
	if last == 0 {
		return ""
	}
	sb.WriteString(command[last:])
	out := sb.String()
	if out == command {
		return ""
	}
	return out
}

// wordList expands the groups of the word command[ws:we] into the
// space-joined words a shell produces for it: one copy of the word per
// combination of items, in shell order. Groups that overlap an earlier one
// (the two parsers can find the same `@(x)`) are dropped; past
// maxGroupWordListWords, trailing groups are left as written.
func wordList(command string, ws, we int, groups []braceGroup) (string, bool) {
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].start != groups[j].start {
			return groups[i].start < groups[j].start
		}
		return groups[i].end < groups[j].end
	})
	gs := groups[:0]
	for _, g := range groups {
		if g.start < ws || g.end > we {
			continue
		}
		if n := len(gs); n > 0 && g.start < gs[n-1].end {
			continue
		}
		gs = append(gs, g)
	}
	for {
		total := 1
		for _, g := range gs {
			total *= len(g.items)
		}
		if total <= maxGroupWordListWords || len(gs) <= 1 {
			break
		}
		gs = gs[:len(gs)-1]
	}
	if len(gs) == 0 {
		return "", false
	}
	copies := []string{""}
	last := ws
	for _, g := range gs {
		prefix := command[last:g.start]
		next := make([]string, 0, len(copies)*len(g.items))
		for _, c := range copies {
			for _, item := range g.items {
				next = append(next, c+prefix+item)
			}
		}
		copies = next
		last = g.end
	}
	if len(copies) > maxGroupWordListWords {
		copies = copies[:maxGroupWordListWords]
	}
	suffix := command[last:we]
	for i := range copies {
		copies[i] += suffix
	}
	return strings.Join(copies, " "), true
}
