package shellparse

import (
	"path"
	"sort"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// Long-option prefixes (#5275).
//
// A program whose parser accepts a unique prefix of a long option runs
// `git reset --har` exactly as `git reset --hard`, and `tar
// --use-compress-progra=CMD` exactly as `--use-compress-program=CMD`. Rules
// name the option as the whole word, so the abbreviated command decided below
// its full spelling. ExpandLongOptionPrefixes writes such words out in full;
// the policy engine evaluates that text as a second reading and keeps it only
// when strictly more restrictive (the #4289 construction), so it can raise a
// command to what its full spelling decides and never lower one.
//
// A word is expanded only when all of these hold:
//   - its program is on the closed list in longOptionTables (for git, its
//     subcommand is), reached through any exec wrappers;
//   - it is `--p` or `--p=…`, with p a PROPER prefix of exactly one name in
//     that program's table. A prefix of two names is ambiguous, and the tool
//     itself refuses it (`git push --forc`: --force, --force-with-lease,
//     --force-if-includes), so it runs nothing and is left as written;
//   - the full name is one the caller's rules name (named) or one this
//     package's carrier tables read, so a word nothing reads costs nothing.
// Option scanning stops at `--`. For a program that is also an exec wrapper
// (env, setarch, setpriv), it stops at the wrapped command. xargs is read as
// a wrapper here too: `xargs tar --to-comman=CMD` runs tar with that option.

// longOptionProgramAliases are other names of the same binary.
var longOptionProgramAliases = map[string]string{
	"gtar": "tar", "bsdtar": "tar", "gsort": "sort", "grm": "rm", "genv": "env",
	"ginstall": "install", "gtouch": "touch", "gbase64": "base64",
	"linux32": "setarch", "linux64": "setarch",
}

type longOptionIndex struct {
	// unique maps a table key to its unique proper prefixes, each to the one
	// name it abbreviates.
	unique map[string]map[string]string
	// any holds every key of every unique map: the cheap gate.
	any map[string]bool
	// carrier holds the long options this package's own carrier tables read
	// (shellSourceFlags, shellSourcePositionalOpts): `sort
	// --compress-program=CMD` is read as shell source in Go, not by a rule,
	// so a rule-derived name set alone would miss it (the OSS tree, #5275).
	carrier map[string]bool
}

var (
	longOptionIndexOnce sync.Once
	longOptionIdx       longOptionIndex
)

func longOptions() *longOptionIndex {
	longOptionIndexOnce.Do(func() {
		longOptionIdx = buildLongOptionIndex(longOptionTables)
		longOptionIdx.carrier = map[string]bool{}
		for _, tbl := range []map[string]map[string]bool{shellSourceFlags, shellSourcePositionalOpts} {
			for _, flags := range tbl {
				for f := range flags {
					if strings.HasPrefix(f, "--") {
						longOptionIdx.carrier[f[2:]] = true
					}
				}
			}
		}
	})
	return &longOptionIdx
}

func buildLongOptionIndex(tables map[string]string) longOptionIndex {
	idx := longOptionIndex{unique: map[string]map[string]string{}, any: map[string]bool{}}
	for key, list := range tables {
		names := strings.Fields(list)
		count := map[string]int{}
		owner := map[string]string{}
		for _, n := range names {
			for k := 1; k <= len(n); k++ {
				count[n[:k]]++
				owner[n[:k]] = n
			}
		}
		u := map[string]string{}
		for p, c := range count {
			// c counts every name that starts with p, p itself included when
			// p is a name, so c == 1 with p shorter than its owner is a
			// proper prefix of one name and of nothing else.
			if c == 1 && len(p) < len(owner[p]) {
				u[p] = owner[p]
				idx.any[p] = true
			}
		}
		idx.unique[key] = u
	}
	return idx
}

// mayHaveLongOptionPrefix reports whether some `--word` in command is a unique
// prefix in any table. Commands without one pay this scan and no parse.
func mayHaveLongOptionPrefix(command string, idx *longOptionIndex) bool {
	for i := 0; ; {
		j := strings.Index(command[i:], "--")
		if j < 0 {
			return false
		}
		s := i + j + 2
		e := s
		for e < len(command) && isLongOptionNameByte(command[e]) {
			e++
		}
		if e > s && idx.any[command[s:e]] {
			return true
		}
		i = s
	}
}

func isLongOptionNameByte(c byte) bool {
	return c == '-' || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9')
}

// ExpandLongOptionPrefixes returns command with every unique long-option
// prefix of a listed program written as the option it abbreviates, when named
// reports that option as one the rules read; "" when nothing changes or the
// command does not parse.
func ExpandLongOptionPrefixes(command string, named func(string) bool) string {
	if named == nil || !strings.Contains(command, "--") {
		return ""
	}
	idx := longOptions()
	if !mayHaveLongOptionPrefix(command, idx) {
		return ""
	}
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return ""
	}
	type edit struct {
		at, n int
		full  string
	}
	var edits []edit
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			words[i] = w.Lit()
		}
		for i := 0; i < len(words); {
			end, next := len(words), -1
			if isExecWrapper(words[i]) || path.Base(NormalizeExecName(words[i])) == "xargs" {
				if t := wrapperTargetIndex(words[i:]); t > 0 && i+t < len(words) {
					end, next = i+t, i+t
				}
			}
			if key, start := longOptionKey(words, i, end); key != "" {
				u := idx.unique[key]
				for _, w := range call.Args[start:end] {
					if words[start] == "--" {
						break
					}
					start++
					lit, ok := w.Parts[0].(*syntax.Lit)
					if !ok || !strings.HasPrefix(lit.Value, "--") {
						continue
					}
					name, _, hasValue := strings.Cut(lit.Value[2:], "=")
					// Without `=` in this literal, a later quoted part may
					// continue the name (`--har"d"`), so the name is unknown.
					if !hasValue && len(w.Parts) != 1 {
						continue
					}
					full, ok := u[name]
					if !ok || !(named(full) || idx.carrier[full]) {
						continue
					}
					at := int(lit.Pos().Offset())
					if at < 0 || at+2+len(name) > len(command) || command[at:at+2+len(name)] != "--"+name {
						continue
					}
					edits = append(edits, edit{at + 2, len(name), full})
				}
			}
			if next < 0 {
				break
			}
			i = next
		}
		return true
	})
	if len(edits) == 0 {
		return ""
	}
	sort.Slice(edits, func(a, b int) bool { return edits[a].at > edits[b].at })
	out := command
	last := len(command) + 1
	for _, e := range edits {
		if e.at+e.n > last {
			continue // overlapping walk of the same word; already written
		}
		out = out[:e.at] + e.full + out[e.at+e.n:]
		last = e.at
	}
	return out
}

// LongOptionTable returns the option names of a table key ("rm", "git
// reset"), nil for a program not on the list. For tests.
func LongOptionTable(key string) []string {
	if list, ok := longOptionTables[key]; ok {
		return strings.Fields(list)
	}
	return nil
}

// longOptionKey returns the table key for the program at words[i] and the
// index of its first option word, or "" when the program (for git, its
// subcommand) has no table. end bounds the program's own words.
func longOptionKey(words []string, i, end int) (string, int) {
	name := path.Base(NormalizeExecName(words[i]))
	if a, ok := longOptionProgramAliases[name]; ok {
		name = a
	}
	if name != "git" {
		if _, ok := longOptionTables[name]; ok {
			return name, i + 1
		}
		return "", 0
	}
	for j := i + 1; j < end; j++ {
		w := words[j]
		switch {
		case gitValueGlobalOptions[w]:
			j++
		case strings.HasPrefix(w, "-"):
		case w == "":
			return "", 0 // an expansion: the subcommand is not known
		default:
			if _, ok := longOptionTables["git "+w]; ok {
				return "git " + w, j + 1
			}
			return "", 0
		}
	}
	return "", 0
}
