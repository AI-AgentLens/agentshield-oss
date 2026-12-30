package shellparse

import (
	"path"
	"regexp"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// EnvAssignmentPrefix returns command with env taken out of every `env
// [options] [NAME=value …] program args`: the assignments are written as
// prefix assignments, and a program without any is written on its own. It is
// "" when no command runs a program through env (#5584). env(1) sets each NAME
// and runs the program, which is what the shell does for `NAME=value …
// program args`.
//
// It is the input of a second reading (policy.EvaluateEnvAssignment), never a
// replacement for the text the rules read. The parser takes env off a command
// that runs a program (stripExecWrappers) and the assignments go with it, so
// a rule about an assignment in front of a command never saw one handed to
// env. A text rule anchored to the start of a statement saw env there, not
// the program.
//
// # Which spellings
//
// The command word is env as the parser reads a wrapper (quoted, escaped, an
// absolute path; in any letter case, because macOS runs `ENV`). Options are
// read as GNU coreutils and BSD/macOS document them (envOptions): the ones
// that only change where or how the program starts, or what it inherits, are
// cut with their value. The assignment itself is the same under all of them:
// `-i` and `-u NAME` act before the assignments are applied, so NAME still
// has the value the program sees.
//
// A wrapper in front of env stays when there is no assignment: `sudo env prog`
// is `sudo prog`. With one it is cut too, so that the assignment is in front:
// `sudo env A=1 prog` runs prog with A set, as `A=1 prog` does. A wrapper
// after env always stays.
//
// A quoted assignment is written the way a prefix must be: `"A=x y"` is
// `A="x y"`, and the quotes go when they protect nothing. A word that is an
// assignment to env but cannot be a shell prefix (`a.b=1`, `"$K=v"`) is
// dropped from the reading.
//
// `sudo A=1 prog` hands prog the assignment too (#5585), and is read the same
// way: `A=1 prog`. Whether sudo passes the variable on depends on the sudoers
// policy, which nothing here can see. The reading says what was asked for, as
// the plain prefix does.
//
// # Not read
//
// `env -S 'A=1 prog'` (its value is shell source, read by the carrier table),
// `-0`, `--help` and `--version` (no program runs), an option neither manual
// has, a first operand that starts with an unquoted expansion (`env $(cat .env)
// prog`: the words are usually assignments, not the program), a program word
// that only means something to a shell (`env eval '…'`, see shellOnlyWord), an
// env that another program starts (`find -exec env …`, `xargs env …`), and a
// text the bash parser rejects.
func EnvAssignmentPrefix(command string) string {
	reading, _ := EnvAssignmentReading(command)
	return reading
}

// EnvAssignmentReading is EnvAssignmentPrefix, and says whether an env it took
// out runs a program the shell also has as a builtin (builtinAlsoProgram:
// `env -i echo …`, `command env printf …`). env runs the program. The text
// without env shows the word to a shell, which runs its builtin there, bare or
// behind `command`, and the two differ in what they do with their words: `echo`
// decodes escapes in zsh and sh, /bin/echo writes them as they stand. So the
// reading still decides, and what it names is the builtin's (ADR-043). Asked
// where env is cut, it holds whatever stands in front of env.
func EnvAssignmentReading(command string) (reading string, runsBuiltinTwin bool) {
	if !mayRunThroughEnv(command) {
		return "", false
	}
	file := parseBashFile(command)
	if file == nil {
		return "", false
	}
	var edits []wordEdit
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok {
			abandon.Checkpoint()
			callEdits, twin := envCallEdits(call, command)
			edits = append(edits, callEdits...)
			runsBuiltinTwin = runsBuiltinTwin || twin
		}
		return true
	})
	reading = applyWordEdits(command, edits)
	return reading, runsBuiltinTwin && reading != ""
}

// envCallEdits returns the edits that take env out of one simple command, and
// whether one of those envs runs a builtin that is also a program.
func envCallEdits(call *syntax.CallExpr, text string) (_ []wordEdit, twin bool) {
	args := call.Args
	words := make([]string, len(args))
	for i, w := range args {
		words[i] = WordToString(w)
	}
	at := func(i int) int { return int(args[i].Pos().Offset()) }

	var edits []wordEdit
	var bare []wordEdit // the envs without an assignment since cutFrom
	cutFrom := 0        // where a prefix assignment has to stand
	for i := 0; i < len(args)-1; {
		if !isEnvWord(words[i]) {
			sudo := isSudoWord(words[i])
			if !sudo && !isExecWrapper(words[i]) {
				break
			}
			target := i + wrapperTargetIndex(words[i:])
			if sudo {
				spelled, prog, ok := prefixAssignments(args, words, sudoOperandsStart(words, i+1), text, true)
				if !ok {
					return nil, false
				}
				if len(spelled) > 0 {
					if prog >= len(args) || shellOnlyWord(words[prog]) {
						break // sudo starts a shell or finds no program
					}
					edits = append(edits, wordEdit{at(cutFrom), spelled[0].start, ""})
					edits = append(edits, spelled...)
					bare, cutFrom, target = nil, prog, prog
				}
			}
			i = target
			continue
		}
		prog, stop := envOperandsStart(words, i)
		if stop != envStopOperand {
			break
		}
		// The assignments, then the program.
		spelled, prog, ok := prefixAssignments(args, words, prog, text, false)
		if !ok {
			return nil, false
		}
		if prog >= len(args) || shellOnlyWord(words[prog]) {
			break // env prints, or finds no program: nothing runs
		}
		if len(spelled) > 0 {
			// The first prefix assignment: cut everything in front of it.
			edits = append(edits, wordEdit{at(cutFrom), spelled[0].start, ""})
			edits = append(edits, spelled...)
			bare, cutFrom = nil, prog
		} else if !namesOneProgram(args[prog]) {
			break
		} else {
			bare = append(bare, wordEdit{at(i), at(prog), ""})
		}
		// A path names a file with or without env.
		twin = twin || !strings.Contains(words[prog], "/") && builtinAlsoProgram[strings.ToLower(NormalizeExecName(words[prog]))]
		i = prog
	}
	return append(edits, bare...), twin
}

// prefixAssignments reads the assignments that stand at args[from:] and returns
// the edits that write them as a shell prefix, with the index of the word after
// them. ok is false when a word's position does not fit the text. sudo goes on
// reading options after an assignment (`sudo A=1 -E prog`), env does not.
func prefixAssignments(args []*syntax.Word, words []string, from int, text string, optionsBetween bool) (spelled []wordEdit, next int, ok bool) {
	next = from
	for next < len(args) && holdsLiteralEquals(args[next]) {
		start, end := int(args[next].Pos().Offset()), int(args[next].End().Offset())
		if start >= end || end > len(text) {
			return nil, next, false
		}
		after := next + 1
		if optionsBetween {
			after = sudoOperandsStart(words, after)
		}
		if as, isPrefix := prefixAssignment(text[start:end]); isPrefix {
			spelled = append(spelled, wordEdit{start, end, as})
			if after > next+1 && after < len(args) {
				spelled = append(spelled, wordEdit{int(args[next+1].Pos().Offset()), int(args[after].Pos().Offset()), ""})
			}
		} else if len(spelled) > 0 && after < len(args) {
			spelled = append(spelled, wordEdit{start, int(args[after].Pos().Offset()), ""})
		}
		next = after
	}
	return spelled, next, true
}

// sudoOperandsStart returns the index of the first word at or after from that
// is neither an option of sudo nor an option's value: an assignment, or the
// program. (wrapperTargetIndex steps over the assignments too.)
func sudoOperandsStart(words []string, from int) int {
	i := from
	for i < len(words) && strings.HasPrefix(words[i], "-") {
		if consumesNextToken("sudo", words[i]) {
			i++
		}
		i++
	}
	return min(i, len(words))
}

// isSudoWord reports whether a command word names sudo, the one wrapper besides
// env that takes assignments for the program: sudo(8), "Environment variables to
// be set for the command may also be passed as options to sudo in the form
// VAR=value". doas has no such form. It reads the word as isEnvWord does.
func isSudoWord(word string) bool {
	lower := strings.ToLower(NormalizeExecName(word))
	return path.Base(lower) == "sudo" && isExecWrapper(lower)
}

// namesOneProgram reports whether the word is the program env runs: not when
// it starts with an unquoted expansion, which may give assignments or nothing.
func namesOneProgram(w *syntax.Word) bool {
	switch w.Parts[0].(type) {
	case *syntax.Lit, *syntax.SglQuoted, *syntax.DblQuoted:
		return true
	}
	return false
}

// shellOnlyWord reports whether env finds no program behind the word that does
// what the shell does for it: a builtin or a reserved word. env runs programs,
// so `env eval 'cat x'` fails and runs nothing, while the text without env
// would run it. The list is the shell library's own (interp.IsBuiltin, POSIX
// and bash), less the builtins that are programs too, plus zshOnlyBuiltins.
func shellOnlyWord(word string) bool {
	w := strings.ToLower(NormalizeExecName(word))
	return !builtinAlsoProgram[w] && (interp.IsBuiltin(w) || syntax.IsKeyword(w) || zshOnlyBuiltins[w])
}

// zshOnlyBuiltins are the zsh builtins and precommand words the library does
// not list that change the shell, load code into it, or run what follows.
// zsh's other own builtins (print, vared, whence, …) only print or edit; they
// still give a reading.
var zshOnlyBuiltins = map[string]bool{
	"autoload": true, "emulate": true, "setopt": true, "unsetopt": true,
	"zmodload": true, "zstyle": true,
	"noglob": true, "nocorrect": true, "repeat": true, "sched": true,
}

// builtinAlsoProgram are the builtins and the reserved word that also exist as
// a program with the same effect on what follows. macOS ships `command` as a
// script that runs its arguments. cd, read, umask and the other scripts next
// to it are left out: they act on their own process and change nothing here.
var builtinAlsoProgram = map[string]bool{
	"echo": true, "printf": true, "test": true, "[": true, "true": true, "false": true,
	"kill": true, "pwd": true, "newgrp": true, "command": true, "time": true,
}

// isEnvWord reports whether a command word names env: as isExecWrapper reads
// one, in any letter case (a case-insensitive filesystem runs `ENV`).
func isEnvWord(word string) bool {
	lower := strings.ToLower(NormalizeExecName(word))
	return path.Base(lower) == "env" && isExecWrapper(lower)
}

// envOption says what one env option does to this reading.
type envOption int

const (
	envOptionUnknown envOption = iota // not read: the walk stops
	envOptionFlag                     // stands alone (an optional value is attached)
	envOptionValue                    // takes a value, attached or the next word
)

// envOptions are env's options in GNU coreutils 9 (env --help) and in the
// macOS and FreeBSD env(1). Left out on purpose, so that a command with one
// gives no reading: -S/--split-string (the value is the command line), -0/
// --null (an error with a program), --help and --version.
var envOptions = map[string]envOption{
	"i": envOptionFlag, "v": envOptionFlag,
	"u": envOptionValue, "C": envOptionValue, "a": envOptionValue, // -a: GNU 9.5
	"P": envOptionValue, "L": envOptionValue, "U": envOptionValue, // BSD

	"ignore-environment": envOptionFlag, "debug": envOptionFlag,
	"block-signal": envOptionFlag, "default-signal": envOptionFlag,
	"ignore-signal": envOptionFlag, "list-signal-handling": envOptionFlag,
	"unset": envOptionValue, "chdir": envOptionValue, "argv0": envOptionValue,
}

// envStop says where a walk over env's options ended.
type envStop int

const (
	envStopOperand envStop = iota // at the first operand
	envStopNothing                // no operand, or --help or --version: env runs nothing
	envStopSplit                  // at -S/--split-string: the value is the command line
	envStopOption                 // at an option this reading does not cover
)

// envOperandsStart returns the index of env's first operand (an assignment or
// the program) for the env at words[i], or where the walk stopped before one:
// at an option this reading does not cover, or at the end. env stops reading
// options at the first operand.
func envOperandsStart(words []string, i int) (int, envStop) {
	for j := i + 1; j < len(words); j++ {
		w := pathnorm.StripShellQuotes(words[j])
		switch {
		case w == "--":
			if j+1 >= len(words) {
				return j, envStopNothing
			}
			return j + 1, envStopOperand
		case w == "-": // the old spelling of -i
			continue
		case strings.HasPrefix(w, "--"):
			written, _, attached := strings.Cut(w[2:], "=")
			name := written
			if envOptions[name] == envOptionUnknown || len(name) == 1 {
				name = longOptions().unique["env"][name] // getopt_long takes a unique prefix
			}
			switch envOptions[name] {
			case envOptionValue:
				if !attached {
					j++
				}
			case envOptionUnknown:
				if name == "" {
					name = written
				}
				switch name {
				case "help", "version":
					return j, envStopNothing
				case "split-string":
					return j, envStopSplit
				}
				return j, envStopOption
			}
		case strings.HasPrefix(w, "-"):
			for k := 1; k < len(w); k++ {
				kind := envOptions[w[k:k+1]]
				if kind == envOptionUnknown {
					if w[k] == 'S' {
						return j, envStopSplit
					}
					return j, envStopOption
				}
				if kind == envOptionValue {
					if k == len(w)-1 {
						j++
					}
					break
				}
			}
		default:
			return j, envStopOperand
		}
	}
	return len(words), envStopNothing
}

// holdsLiteralEquals reports whether the word holds a `=` outside every
// expansion: env reads any such operand as an assignment.
func holdsLiteralEquals(w *syntax.Word) bool {
	for _, p := range w.Parts {
		switch p := p.(type) {
		case *syntax.Lit:
			if strings.Contains(p.Value, "=") {
				return true
			}
		case *syntax.SglQuoted:
			if strings.Contains(p.Value, "=") {
				return true
			}
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if l, ok := q.(*syntax.Lit); ok && strings.Contains(l.Value, "=") {
					return true
				}
			}
		}
	}
	return false
}

// quotesProtectNothing matches a quoted value that means the same unquoted in
// a prefix assignment, where the shell neither splits nor globs: plain
// characters, and in double quotes plain variable references. `~` is not one:
// unquoted it expands.
var (
	plainSingleQuoted = regexp.MustCompile(`^\$?'([\w./:,@%+=-]*)'$`)
	plainDoubleQuoted = regexp.MustCompile(`^"((?:[\w./:,@%+=-]|\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\})*)"$`)
)

// prefixAssignment writes one env operand's source text as a shell prefix
// assignment; ok is false when the shell has no spelling for it (the name is
// not an identifier, or is computed).
func prefixAssignment(raw string) (string, bool) {
	var name strings.Builder
	quote := "" // the quote open at the byte being read, as written
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '=':
			if !wrapperAssignRe.MatchString(name.String() + "=") {
				return "", false
			}
			value := quote + raw[i+1:]
			if quote != "" {
				if m := plainSingleQuoted.FindStringSubmatch(value); m != nil {
					value = m[1]
				} else if m := plainDoubleQuoted.FindStringSubmatch(value); m != nil {
					value = m[1]
				}
			}
			return name.String() + "=" + value, true
		case quote != "" && c == quote[len(quote)-1]:
			quote = ""
		case quote == "" && (c == '\'' || c == '"'):
			quote = string(c)
		case quote == "" && c == '$' && i+1 < len(raw) && raw[i+1] == '\'':
			quote = "$'"
			i++
		case quote == "" && c == '\\' && i+1 < len(raw):
			i++
			if raw[i] != '\n' {
				name.WriteByte(raw[i])
			}
		default:
			// A `$`, a backquote or a backslash inside quotes lands in the
			// name and fails the identifier check above.
			name.WriteByte(c)
		}
	}
	return "", false
}

// mayRunThroughEnv is the byte scan in front of the parse: the word env with
// another word after it, or the word sudo and a `=` after it. A miss is main's
// behaviour for the command.
func mayRunThroughEnv(command string) bool {
	if holdsCommandWord(command, "env") >= 0 {
		return true
	}
	i := holdsCommandWord(command, "sudo")
	return i >= 0 && strings.Contains(command[i:], "=")
}

// holdsCommandWord returns the offset of the last byte of the first word that
// spells name (in any case, a path in front, quotes and escapes in it skipped)
// and is not the end of the command, or -1. name is at most six lower-case letters.
func holdsCommandWord(command, name string) int {
	var want, seen uint64 // the bytes read so far, the last one lowest
	for i := 0; i < len(name); i++ {
		want = want<<8 | uint64(name[i])
	}
	bits := 8 * uint(len(name))
	for i := 0; i < len(command)-2; i++ {
		d := command[i]
		if d == '\\' && command[i+1] == '\n' {
			i++
			continue
		}
		if d == '\'' || d == '"' || d == '\\' {
			continue
		}
		if 'A' <= d && d <= 'Z' {
			d |= 0x20
		}
		seen = seen<<8 | uint64(d)
		if seen&(1<<bits-1) != want {
			continue
		}
		before := byte(seen >> bits)
		if (before == '/' || !isEnvWordByte(before)) && !isEnvWordByte(command[i+1]) {
			return i
		}
	}
	return -1
}

func isEnvWordByte(c byte) bool {
	return c == '_' || c == '-' || c == '.' || c == '/' || c == '=' ||
		'0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z'
}
