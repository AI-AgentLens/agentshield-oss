package analyzer

import (
	"path"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// The home folder's other spellings, for a structural rule's tilde patterns
// (#5354). matchStructuralRuleHome says when this reading is taken and how it
// is joined with the evaluation as written.

// homeSpelling is the home folder for the second evaluation of a structural
// rule. A nil *homeSpelling reads every argument as written.
type homeSpelling struct {
	// dir is the folder's absolute path in slash form with no trailing slash,
	// or "" when it is unknown or a root: then only the variable spellings
	// are read.
	dir string
}

// newHomeSpelling is the reading for home, the engine's home folder.
//
// The folder is kept in slash form on every OS (path.Clean, not
// filepath.Clean, which writes backslashes on Windows): a tilde pattern is
// written with `/`, so only a word that spells the folder with `/` can match
// one once folded. That is how Git Bash's reading presents a Windows path.
func newHomeSpelling(home string) *homeSpelling {
	dir := path.Clean(toSlash(home)) // "." for an empty home
	if dir == "." || dir == "/" || (len(dir) == 2 && dir[1] == ':') {
		dir = "" // unknown, or a root, which every absolute path starts with
	}
	return &homeSpelling{dir: dir}
}

// read returns arg, a word as the parser gives it, as the second evaluation
// reads it under r: quote removal as r does it, with a leading home folder
// written `~`. The home folder is $HOME or ${HOME} where the shell expands it
// (foldHomeVariable), or the folder's absolute path followed by `/` or the
// end of the word. Any other word is r's reading of it, unchanged.
func (h *homeSpelling) read(arg string, r quoteReading, goos string) string {
	// The variable is folded before quote removal: main's quote removal
	// returns a word that holds a `$` as written, quotes and all.
	return h.foldDir(r.wordOn(foldHomeVariable(arg), goos))
}

// foldDir returns word with the folder's absolute path at its start, followed
// by `/` or the end of the word, written `~`.
func (h *homeSpelling) foldDir(word string) string {
	if h.dir == "" || !strings.HasPrefix(word, h.dir) {
		return word
	}
	if rest := word[len(h.dir):]; rest == "" || rest[0] == '/' {
		return "~" + rest
	}
	return word
}

// foldHomeVariable returns arg with a leading $HOME or ${HOME} written `~`,
// in the two places the shell expands it at the start of a word: unquoted
// (pathnorm.FoldHomeVar), and inside the double quotes that open the word
// (`"$HOME"/x`, `"$HOME/x"`). The name must end there: at a `/`, at the end
// of the word, or at the closing quote followed by one of those. So
// $HOMEBREW_PREFIX and ${HOME:-x} are left alone, and so is a single-quoted
// word, where the shell expands nothing. A double quote the variable sat in
// stays open for the rest of the word. Any other word is returned as it is.
func foldHomeVariable(arg string) string {
	inner, quoted := strings.CutPrefix(arg, `"`)
	if !quoted {
		return pathnorm.FoldHomeVar(arg)
	}
	for _, name := range [...]string{"${HOME}", "$HOME"} {
		rest, ok := strings.CutPrefix(inner, name)
		if !ok {
			continue
		}
		if after, closed := strings.CutPrefix(rest, `"`); closed {
			if after == "" || after[0] == '/' {
				return "~" + after // "$HOME"/x
			}
		} else if strings.HasPrefix(rest, "/") {
			return `~"` + rest // "$HOME/x"
		}
		return arg
	}
	return arg
}

// isTildeGlob reports whether pattern names a path under the home folder the
// way the packs write it.
func isTildeGlob(pattern string) bool {
	return pattern == "~" || strings.HasPrefix(pattern, "~/")
}

// hasTildeGlob reports whether any pattern of lists is a tilde pattern: the
// gate for a rule's second evaluation.
func hasTildeGlob(lists ...[]string) bool {
	for _, patterns := range lists {
		for _, pattern := range patterns {
			if isTildeGlob(pattern) {
				return true
			}
		}
	}
	return false
}

// matchArgGlobHome is matchArgGlobOn in the evaluation that reads home: a
// tilde pattern is compared with the argument as homeSpelling.read reads it.
// With a nil home, or any other pattern, it is matchArgGlobOn. The word is read
// as goos runs it and the glob compared as globOS does (StructuralRule.globOS).
func matchArgGlobHome(arg, pattern string, r quoteReading, home *homeSpelling, goos, globOS string) bool {
	var word string
	if home == nil || !isTildeGlob(pattern) {
		word = r.wordOn(arg, goos)
	} else {
		word = home.read(arg, r, goos)
	}
	if r == readBash && goos == "windows" {
		pattern = toSlash(pattern)
	}
	return matchWordGlob(word, pattern, globOS)
}
