package shellparse

import (
	"regexp"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// A shell's `+c` is its `-c` (#5382). The POSIX-family shells read an option
// cluster that starts with `+` as they read one that starts with `-`, except
// that each setting it names is turned off rather than on, and `c` is not a
// setting: `bash +c 'TEXT'` runs TEXT exactly as `bash -c 'TEXT'` does. The
// parser files a `+` word as an operand, so the text decided as data (AUDIT)
// where `-c` BLOCKs.
//
// plusCShells are the shells checked to do this, on macOS 2026-12-17, each
// given `touch <marker>` after `+c`, `+xc`, `+cx` and `-e +c`: bash 3.2 and
// 5.3, /bin/sh, zsh 5.9, dash, ksh93 (/bin/ksh), and the same binaries
// invoked as rbash, rzsh, rksh and ksh93. Every one ran the text. csh and
// tcsh ran nothing, so they are not listed. fish, mksh and ash were not
// available to check and are not listed either: a shell missing here decides
// as before #5382.
var plusCShells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"ksh93": true, "rbash": true, "rzsh": true, "rksh": true,
}

// plusCClusterRe is the cheap test before the parse: a `+` and then letters
// up to a `c`. Every word RespellShellPlusC rewrites contains one.
var plusCClusterRe = regexp.MustCompile(`\+[A-Za-z]*c`)

// RespellShellPlusC returns command with every `+` option cluster that holds
// `c`, among the options of a shell in plusCShells, written with `-` instead:
// `bash +c 'TEXT'` becomes `bash -c 'TEXT'`, `sudo sh +xc X` becomes
// `sudo sh -xc X`. It returns "" when there is no such cluster or the command
// does not parse.
//
// The rewrite is the command the shell runs. Turning a setting on instead of
// off (`+x` is no trace, `-x` is trace) changes what the shell prints, not
// what it runs, so the rewritten cluster keeps the others' letters. Every
// other byte is kept as written: the spans are spliced into the original text.
//
// A shell is found the way the parser finds the executable: exec wrappers
// (sudo, env, nohup, ...) are peeled first, and a shell named by an absolute
// or home-anchored path is read by its program name (#3991). Its options are
// read as these shells read them, the grammar policy's shellDashCPayload
// models: `-` or `+` clusters of letters, where each `o` or `O` takes the
// next word as its value; long options, of which `--rcfile` and
// `--init-file` take one; `--`, a lone `-` or the first operand ends them. A
// `+c` after the first operand is that script's own argument and is kept.
//
// Only the command's own words are read. A `+c` inside a carrier's payload
// (`bash -c 'sh +c "..."'`) is inside one quoted word here and is kept, the
// gap the #5382 tests pin.
//
// The caller (policy.Engine.EvaluateQuotedFlags) evaluates this text as a
// SECOND reading and keeps it only when strictly more restrictive (#3991,
// #4289). It is not a parser change, for the reasons quoted flags are not one:
// a parser that read `+c` as `-c` would also change what the paths that relax
// a verdict see (flags_none, the pipe-to-interpreter -c exemption), and its
// payload would outrank a heredoc body in ExtractInlineCode.
func RespellShellPlusC(command string) string {
	if !plusCClusterRe.MatchString(command) {
		return ""
	}
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return ""
	}
	type span struct {
		start, end int
		value      string
	}
	var spans []span
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			start, end := int(w.Pos().Offset()), int(w.End().Offset())
			if start < 0 || end > len(command) || start >= end {
				return true
			}
			words[i] = command[start:end]
		}
		rest := StripExecWrappers(words)
		first := len(words) - len(rest)
		if len(rest) < 2 || !isPlusCShell(rest[0]) {
			return true
		}
		for i := 1; i < len(rest); i++ {
			w := pathnorm.StripShellQuotes(rest[i])
			if w == "--" || w == "-" {
				break
			}
			if strings.HasPrefix(w, "--") {
				if w == "--rcfile" || w == "--init-file" {
					i++
				}
				continue
			}
			if len(w) < 2 || (w[0] != '-' && w[0] != '+') || !isASCIILetters(w[1:]) {
				break // the first operand
			}
			if w[0] == '+' && strings.ContainsRune(w[1:], 'c') {
				arg := call.Args[first+i]
				spans = append(spans, span{int(arg.Pos().Offset()), int(arg.End().Offset()), "-" + w[1:]})
			}
			i += strings.Count(w[1:], "o") + strings.Count(w[1:], "O")
		}
		return true
	})
	if len(spans) == 0 {
		return ""
	}
	// Each span is one plain option word, so none holds a nested word and
	// none overlaps another. Splice from the end so earlier offsets stay valid.
	sort.Slice(spans, func(i, j int) bool { return spans[i].start > spans[j].start })
	out := command
	for _, s := range spans {
		out = out[:s.start] + s.value + out[s.end:]
	}
	return out
}

// isPlusCShell reports whether the command word w names a shell in
// plusCShells: by its program name when spelled as a path (#3991), with a
// trailing version (`bash5`, `bash-5.2`) read as the shell it versions.
func isPlusCShell(w string) bool {
	name := ProgramName(NormalizeExecName(w))
	if plusCShells[name] {
		return true
	}
	base := stripShellVersion(name)
	return base != "" && plusCShells[base]
}

func isASCIILetters(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return s != ""
}
