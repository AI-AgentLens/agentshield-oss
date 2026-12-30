package shellparse

import (
	"path"
	"regexp"
	"strings"
)

// The files an inline Python program certainly runs, for
// sf-block-download-execute (#5538, ADR-027). The answer turns a record into a
// BLOCK, so the bar is the opposite of python_reads.go's: only the exact shape
// Gary decided on counts, a call that opens a file named by a plain string and
// runs its text. Every other spelling (a variable, sys.argv, an edited text,
// a here-document) names nothing here and stays recorded.
var (
	// pyRunsFile matches one such call. The name is in the first or second group.
	pyRunsFile = func() *regexp.Regexp {
		name := "[rR]?(?:'([^'\"\\\\\n$`]+)'|\"([^'\"\\\\\n$`]+)\")" // no escape, no shell variable
		option := `(?:(?:mode|encoding|errors)\s*=\s*)?['"][\w-]+['"]\s*`
		opened := `open\(\s*` + name + `\s*(?:,\s*` + option + `)*\)\s*\.\s*read\(\s*\)`
		byPath := `(?:pathlib\.)?Path\(\s*` + name + `\s*\)\s*\.\s*read_(?:text|bytes)\(\s*(?:` + option + `)?\)`
		return regexp.MustCompile(`^(?:` +
			`(?:exec|eval)\s*\(\s*(?:` + opened + `|` + byPath + `)\s*[,)]|` +
			`(?:exec|eval)\s*\(\s*compile\s*\(\s*(?:` + opened + `|` + byPath + `)\s*,|` +
			`runpy\.run_path\(\s*` + name + `\s*[,)])`)
	}()
	// doubleQuoteEscapes is what the shell removes inside double quotes, which
	// payloadValue leaves.
	doubleQuoteEscapes = strings.NewReplacer(`\\`, `\`, `\"`, `"`, "\\`", "`", "\\\n", "")
	pyCodeOption       = regexp.MustCompile(`(?s)^-[bBdEIOPqsSu]*c(.*)$`)
)

// InlinePythonRuns returns the files that seg, `python3 [options] -c CODE`,
// opens and runs. The caller has decided that seg's program is Python.
func InlinePythonRuns(seg CommandSegment) []string {
	raw, ok := inlinePythonWord(seg.RawWords)
	if !ok {
		return nil
	}
	code := pyCodeOption.ReplaceAllString(payloadValue(raw), "$1")
	if strings.HasPrefix(raw, `"`) {
		code = doubleQuoteEscapes.Replace(code)
	}
	return pythonRunsFiles(code)
}

// inlinePythonWord returns the word that holds python's -c program: the word
// after -c, or the -c word itself when the program is attached to it. A -c
// after a script file or -m belongs to that program, not to Python.
func inlinePythonWord(words []string) (string, bool) {
	for i := 0; i < len(words); i++ {
		w := payloadValue(words[i])
		if m := pyCodeOption.FindStringSubmatch(w); m != nil {
			if m[1] != "" {
				return words[i], true
			}
			if i+1 < len(words) {
				return words[i+1], true
			}
			return "", false
		}
		if pythonOptions.takesValue.MatchString(w) {
			i++
		} else if !pythonOptions.alone.MatchString(w) {
			return "", false
		}
	}
	return "", false
}

// pythonRunsFiles returns the file of every pyRunsFile call in code. A call
// inside a string or a comment is text, and `x.exec(...)` is another function.
func pythonRunsFiles(code string) []string {
	var files []string
	for rest, prev := code, byte('\n'); rest != ""; {
		if m := pyString.FindStringSubmatch(rest); m != nil {
			_, after, ok := cutPythonString(rest[len(m[0]):], m[2])
			if !ok {
				return nil // not a Python program: nothing in it runs
			}
			rest, prev = after, '"'
			continue
		}
		if rest[0] == '#' {
			if i := strings.IndexByte(rest, '\n'); i >= 0 {
				rest = rest[i:]
				continue
			}
			return files
		}
		if w := pyWord.FindString(rest); w != "" {
			if m := pyRunsFile.FindStringSubmatch(rest); m != nil && prev != '.' {
				files = append(files, path.Clean(strings.Join(m[1:], "")))
			}
			rest, prev = rest[len(w):], w[len(w)-1]
			continue
		}
		if c := rest[0]; c != ' ' && c != '\t' {
			prev = c
		}
		rest = rest[1:]
	}
	return files
}
