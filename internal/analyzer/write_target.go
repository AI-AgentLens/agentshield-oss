package analyzer

import (
	"cmp"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The file an `action:` rule's command writes (ADR-033, step 2b): redirects_to,
// and the folder a relative path of an action rule starts from. Both only ever
// add a finding, as word_pattern.go says of the argument patterns.

// writesFile reports whether rd opens a file for writing. `>&2` and `2>&-`
// name a descriptor and no file.
func writesFile(rd shellparse.Redirect) bool {
	switch rd.Op {
	case ">", ">>", ">|", "&>", "&>>", "<>":
		return rd.Path != ""
	case ">&":
		return strings.Trim(rd.Path, "0123456789-") != ""
	}
	return false
}

// matchWrites reports whether one of rds writes a file rule's redirects_to
// names. dir is the folder a relative target starts from, "" for the
// evaluation's own (StructuralRule.wordDir). Without the key it holds.
func matchWrites(rds []shellparse.Redirect, dir string, rule StructuralRule, r quoteReading) bool {
	if len(rule.RedirectsTo) == 0 {
		return true
	}
	return slices.ContainsFunc(rds, func(rd shellparse.Redirect) bool {
		if !writesFile(rd) {
			return false
		}
		from := dir
		if rd.Dir != "" {
			from = rd.Dir
		}
		spellings := rule.spellings(rd.Path, from, r)
		return slices.ContainsFunc(rule.RedirectsTo, func(p WordPattern) bool { return p.matchesAny(spellings) })
	})
}

// matchLooseWrites asks redirects_to about the redirects no single command
// owns: one on a group or a loop (`{ a; b; } > f`), and one with no command
// (`> f`). Only a block that says nothing about a command reads them.
func matchLooseWrites(parsed *ParsedCommand, rule StructuralRule, r quoteReading) bool {
	return len(rule.RedirectsTo) > 0 && rule.namesNoCommand() &&
		slices.ContainsFunc(shellparse.AllParsedCommands(parsed), func(pc *ParsedCommand) bool {
			return matchWrites(pc.Redirects, "", rule, r)
		})
}

// spellings is every spelling word is compared in (wordSpellings), and for a
// relative path the ones of the file it names from dir: after `cd ~/.x`, the
// word `f` is `~/.x/f` too.
func (rule StructuralRule) spellings(word, dir string, r quoteReading) []string {
	out := wordSpellings(word, r, rule.wordHome, runtime.GOOS)
	if dir == "" {
		dir = rule.wordDir
	}
	if dir == "" || dir == dirUnknown {
		return out
	}
	for _, s := range out[:len(out):len(out)] {
		if !relativePath(s) {
			continue
		}
		full := path.Join(dir, s)
		if rule.wordHome != nil {
			full = rule.wordHome.foldDir(full)
		}
		if !slices.Contains(out, full) {
			out = append(out, full)
		}
	}
	return out
}

// relativePath reports whether s can be a path that starts from the working
// folder: not an absolute one, a home folder, an expansion, an option, a URL
// or a Windows drive. A word that still has its quote is not one either: its
// spelling without the quotes is asked as well.
func relativePath(s string) bool {
	return s != "" && !strings.ContainsAny(s[:1], "/~$`-\\\"'") && !strings.Contains(s, "://") && (len(s) < 2 || s[1] != ':')
}

// dirUnknown is the working folder after a `cd` whose target is not known
// (`cd "$D"`, `cd -`, `popd` without its `pushd`).
const dirUnknown = "?"

// withDirs returns parsed with the folder each command and loose redirect
// starts from, where a `cd`, `pushd` or `popd` before it moved away from cwd.
// Without one it returns parsed itself.
//
// The order is the text's. A `cd` in a subshell ends with the subshell, and a
// nested shell or a substitution starts from the folder at its place in the
// line. A `cd` in a branch, a pipe stage or a function's body is taken to hold
// for the rest of the line, which can be wrong either way: a path is then read
// from a folder the shell did not go to.
func withDirs(parsed *ParsedCommand, cwd string, home *homeSpelling) *ParsedCommand {
	if parsed == nil || !slices.ContainsFunc(allSegments(parsed), changesDir) {
		return parsed
	}
	return dirsFrom(parsed, cwd, home)
}

func changesDir(seg CommandSegment) bool {
	return seg.Executable == "cd" || seg.Executable == "pushd" || seg.Executable == "popd"
}

// shellDir is one shell of a line, the line's own or a `( … )` in it: the
// folder it is in and the ones its pushd left.
type shellDir struct {
	id     uint // its last CommandSegment.Subshells, 0 for the line's own
	dir    string
	pushed []string
}

func (sh *shellDir) move(seg CommandSegment, home *homeSpelling) {
	if seg.Executable == "popd" {
		sh.dir = dirUnknown
		if n := len(sh.pushed); n > 0 {
			sh.dir, sh.pushed = sh.pushed[n-1], sh.pushed[:n-1:n-1]
		}
		return
	}
	from := sh.dir
	sh.dir = dirAfter(seg, from, home)
	if seg.Executable == "pushd" {
		sh.pushed = append(slices.Clip(sh.pushed), from)
	}
}

func dirsFrom(parsed *ParsedCommand, dir string, home *homeSpelling) *ParsedCommand {
	out := *parsed
	out.Segments = slices.Clone(parsed.Segments)
	shells := []shellDir{{dir: dir}}
	after := make([]string, len(out.Segments)) // the folder each command leaves its shell in
	for i := range out.Segments {
		in, n := out.Segments[i].Subshells, 0
		for n < len(in) && n+1 < len(shells) && shells[n+1].id == in[n] {
			n++
		}
		shells = shells[:n+1]
		for _, id := range in[n:] {
			around := shells[len(shells)-1]
			shells = append(shells, shellDir{id: id, dir: around.dir, pushed: around.pushed})
		}
		sh := &shells[len(shells)-1]
		out.Segments[i].Dir = sh.dir
		if changesDir(out.Segments[i]) {
			sh.move(out.Segments[i], home)
		}
		after[i] = sh.dir
	}
	// dirAt is the folder at a place in the text, in the shell in names: the
	// one the last command before it left, of that shell or one around it.
	dirAt := func(at uint, in []uint) string {
		n, _ := slices.BinarySearchFunc(out.Segments, at, func(seg CommandSegment, at uint) int { return cmp.Compare(seg.At, at) })
		for i := n - 1; i >= 0; i-- {
			if s := out.Segments[i].Subshells; len(s) <= len(in) && slices.Equal(s, in[:len(s)]) {
				return after[i]
			}
		}
		return dir
	}
	out.Redirects = slices.Clone(parsed.Redirects)
	for i := range out.Redirects {
		out.Redirects[i].Dir = dirAt(out.Redirects[i].At, out.Redirects[i].Subshells)
	}
	out.Subcommands = make([]*ParsedCommand, len(parsed.Subcommands))
	for i, sub := range parsed.Subcommands {
		if sub != nil {
			out.Subcommands[i] = dirsFrom(sub, dirAt(sub.At, sub.Subshells), home)
		}
	}
	return &out
}

// dirAfter is the working folder after seg, a `cd` or `pushd` run in dir.
func dirAfter(seg CommandSegment, dir string, home *homeSpelling) string {
	operands, _ := operandWords(seg.RawWords, readMain)
	if len(operands) == 0 {
		if seg.Executable == "cd" {
			return "~"
		}
		return dirUnknown // pushd swaps with a folder the text does not name
	}
	to := dropQuotes(readMain.word(foldHomeVariable(operands[0])))
	if runtime.GOOS == "windows" {
		to = toSlash(dropQuotes(readBash.word(foldHomeVariable(operands[0]))))
	}
	switch {
	case to == "" || to == "-" || strings.ContainsAny(to, "$`"):
		return dirUnknown
	case !relativePath(to):
		to = path.Clean(to)
	case dir == dirUnknown:
		return dirUnknown
	default: // from "", a folder nobody named, the result stays relative
		to = path.Join(dir, to)
	}
	if home != nil {
		to = home.foldDir(to)
	}
	return to
}
