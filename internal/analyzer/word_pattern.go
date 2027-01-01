package analyzer

import (
	"path"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/regexlit"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The argument patterns of an `action:` rule (ADR-033): args_regex and
// args_at. Both only ever add a finding, because an action rule neither
// allows nor negates, so each word is compared in several spellings and one
// match is enough. args_any and args_none, whose match can take a finding
// away, do not read through this file.

// WordPattern is an RE2 pattern that matches a whole word.
type WordPattern struct{ m *regexlit.Matcher }

// ArgAt is one args_at entry: the operand at Pos matches Pattern. Pos counts
// from 1, or from the end when negative (-1 is the last operand).
type ArgAt struct {
	Pos     int
	Pattern WordPattern
}

// CompileWordPattern compiles p as the pattern of a whole word. `.` crosses a
// newline, so a line break inside an argument does not end a match early.
func CompileWordPattern(p string) (WordPattern, error) {
	// p must stand on its own: `a)|(b` is no pattern, but wrapped it would be
	// one that matches part of a word.
	if _, err := syntax.Parse(p, syntax.Perl); err != nil {
		return WordPattern{}, err
	}
	m, err := regexlit.Compile(WholeWordPattern(p))
	if err != nil {
		return WordPattern{}, err
	}
	return WordPattern{m}, nil
}

// WholeWordPattern is the regexp CompileWordPattern builds for p.
// Exported for TestRegexLitParityAgainstCorpus, which checks its prescan.
func WholeWordPattern(p string) string { return `\A(?s:` + p + `)\z` }

func (p WordPattern) matchesAny(spellings []string) bool {
	for _, s := range spellings {
		if p.m.MatchString(s) {
			return true
		}
	}
	return false
}

// matchArgPatterns reports whether seg satisfies rule's args_regex and args_at
// under r. Without either it holds.
//
// It reads RawWords and not Args: Args leaves out the subcommand of a program
// in shellparse.IsSubcommandTool and every `--opt=value`, and keeps `--`.
func matchArgPatterns(seg CommandSegment, rule StructuralRule, r quoteReading) bool {
	if len(rule.ArgsRegex) == 0 && len(rule.ArgsAt) == 0 {
		return true
	}
	operands, values := operandWords(seg.RawWords, r)
	for _, at := range rule.ArgsAt {
		i := at.Pos - 1
		if at.Pos < 0 {
			i = len(operands) + at.Pos
		}
		if i < 0 || i >= len(operands) || !at.Pattern.matchesAny(rule.spellings(operands[i], seg.Dir, r)) {
			return false
		}
	}
	if len(rule.ArgsRegex) == 0 {
		return true
	}
	for _, w := range append(operands, values...) {
		spellings := rule.spellings(w, seg.Dir, r)
		for _, p := range rule.ArgsRegex {
			if p.matchesAny(spellings) {
				return true
			}
		}
	}
	return false
}

// operandWords splits a command's words, as the parser gives them, into its
// operands and the values attached to long options (`--opt=value`). An option
// is a word that starts with `-` once its quotes are removed, other than `-`
// itself. The first `--` is dropped, and every word after it is an operand.
//
// Which options take their value from the next word is not known here, so
// such a value counts as an operand (ADR-033, Limits).
func operandWords(words []string, r quoteReading) (operands, values []string) {
	for i, w := range words {
		bare := dropQuotes(r.word(w))
		switch {
		case bare == "--":
			return append(operands, words[i+1:]...), values
		case len(bare) < 2 || bare[0] != '-':
			operands = append(operands, w)
		case strings.HasPrefix(bare, "--"):
			if name, value, ok := strings.Cut(w, "="); ok {
				// A quote opened before the `=` runs on into the value:
				// `"--file=$HOME/x"` holds "$HOME/x", and `--op$'t=\x61'`
				// holds $'\x61'.
				values = append(values, openQuote(name)+value)
			} else if _, value, ok := strings.Cut(bare, "="); ok {
				// The `=` itself came out of a quote (`$'--opt\x3dv'`), so
				// the word as written has none to cut at.
				values = append(values, value)
			}
		}
	}
	return operands, values
}

// openQuote is the opener of the quote that is still open at the end of s, the
// start of a shell word: `'`, `"`, `$'`, or "" when none is.
func openQuote(s string) string {
	open := ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case open == "" && c == '\\':
			i++
		case open == "" && c == '$' && i+1 < len(s) && s[i+1] == '\'':
			open = "$'"
			i++
		case open == "" && (c == '\'' || c == '"'):
			open = string(c)
		case open != "'" && open != "" && c == '\\':
			i++ // an escape inside "…" or $'…'
		case open != "" && c == open[len(open)-1]:
			open = ""
		}
	}
	return open
}

// wordSpellings is every spelling raw, a word as the parser gives it, is
// compared in, as goos runs it:
//
//   - as args_any reads it: r's quote removal;
//   - with its quotes removed also when it holds a `$`, where quote removal
//     returns the word as written;
//   - with a leading home folder ($HOME, ${HOME} or its absolute path)
//     written `~`;
//
// each of them also with a wildcard over a sensitive path resolved
// (shellparse.DeglobPath) and with its path cleaned, which can bring the home
// folder to the front. The word as it is always stays in the list: path.Clean
// reads `https://h` as `https:/h`.
func wordSpellings(raw string, r quoteReading, home *homeSpelling, goos string) []string {
	out := make([]string, 0, 4)
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	read := r.wordOn(raw, goos)
	forms := []string{read, dropQuotes(read)}
	if home != nil {
		forms = append(forms, home.foldDir(dropQuotes(r.wordOn(foldHomeVariable(raw), goos))))
	}
	for i, form := range forms {
		if slices.Contains(forms[:i], form) {
			continue // the usual word: no `$`, not under the home folder
		}
		for _, s := range [...]string{form, shellparse.DeglobPath(form)} {
			add(s)
			if strings.Contains(s, "/") {
				clean := path.Clean(s)
				add(clean)
				if home != nil {
					add(home.foldDir(clean)) // /etc/../Users/u/x
				}
			}
		}
	}
	return out
}

// dropQuotes removes the quotes and backslashes that quote removal left in s
// because s holds an expansion it does not resolve. Any other word has none
// left, or holds one the shell keeps.
func dropQuotes(s string) string {
	if !strings.ContainsAny(s, "$`") || !strings.ContainsAny(s, `'"\`) {
		return s
	}
	return strings.NewReplacer(`'`, "", `"`, "", `\`, "").Replace(s)
}

// attachedValues are, by interpreter, the option letters whose value is the
// rest of the word: in `perl -Mstrict` or `perl -pi.orig` what follows the M
// or the i is no option.
var attachedValues = map[string]string{"perl": "MmIieExFdDV", "ruby": "rIieECFKx"}

// optionLetters is the flags of a perl or ruby command as that program reads
// them, for the blocks of an `action:` rule. Any other command keeps seg.Flags,
// where each letter after a `-` is an option.
func optionLetters(seg CommandSegment, r quoteReading) map[string]string {
	valued, ok := attachedValues[seg.Executable]
	if !ok {
		return seg.Flags
	}
	flags := map[string]string{}
	for name, value := range seg.Flags {
		if len(name) > 1 {
			flags[name] = value
		}
	}
	for _, w := range seg.RawWords {
		w = dropQuotes(r.word(w))
		if w == "--" {
			break
		}
		if len(w) < 2 || w[0] != '-' || w[1] == '-' {
			continue
		}
		for i, c := range w[1:] {
			if strings.ContainsRune(valued, c) {
				flags[string(c)] = w[i+2:]
				break
			}
			flags[string(c)] = ""
		}
	}
	return flags
}
