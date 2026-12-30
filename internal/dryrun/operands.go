package dryrun

import (
	"context"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The operand run (ADR-047, #5579).
//
// Run answers "which text reaches a shell". Operands answers another question
// about the same command: with which arguments would its programs start? The
// caller (policy.Engine, action_operands.go) puts the answer to `action:` rules
// and to nothing else.
//
// It is a run of its own, on a session of its own, so nothing Run returns can
// change because of it. It differs from Run in what it takes for granted, and
// each difference keeps it from calling a guess a value:
//
//   - a variable the command reads and never sets reads as Unknown, not as
//     empty. Empty is what an unset variable is, but the agent's shell may well
//     have set it, and `$DESTDIR/etc/passwd` is not `/etc/passwd`. The parser
//     makes the same choice (shellparse.NormalizeUnsetParamExp). A variable
//     with a default (`${D:-/x}`) reads its default: the author wrote it;
//   - the positional parameters of a shell the command starts are Unknown;
//   - a file test is true, whatever kind of file it asks for: in Run every
//     path is a directory, so `[ -f "$F" ] && cat "$F"` never reaches cat;
//   - finding texts does not end the run (MaxTexts).

// Bounds of one operand run, beside the run's own budgets. Past either, a
// command is not recorded and reads as written.
const (
	// MaxOperandCommands is the number of commands one run returns.
	MaxOperandCommands = 256
	// MaxOperandBytes is their size in all.
	MaxOperandBytes = 64 << 10
)

// unknownWord is how a command line spells what the run cannot know. A pattern
// reads it as it reads any expansion as written: it starts with a `$`. It is a
// positional parameter because the parser folds no positional.
const unknownWord = "${1}"

// operandLog is what a session collects when it is an operand run.
type operandLog struct {
	lines []string
	seen  map[string]bool
	bytes int
	// unset are the variables the command reads that count as Unknown while
	// nothing sets them.
	unset map[string]bool
	// defaulted are the ones it reads with a default.
	defaulted map[string]bool
}

// Operands interprets script as Run does, running none of it, and returns the
// commands whose arguments it computed, each as a command line with its words
// quoted, in the order they would start. A command whose words are all literal
// is left out, because the caller has read it as written, and so is one whose
// program is named at run time. stop is why the run ended
// early, "" when it did not. It never panics.
func Operands(script, dir string) (lines []string, stop string) {
	log := &operandLog{seen: map[string]bool{}, unset: map[string]bool{}, defaulted: map[string]bool{}}
	res := runSession(context.Background(), script, dir, Backstop, log)
	return res.operands, res.Stop
}

// recordOperands records args, a program the run would start or a builtin it
// calls, when the call at pos names it literally and computes another word.
func (s *session) recordOperands(args []string, at syntax.Pos, pos *positions) {
	// A name from data the run cannot know, or one that holds a space or a
	// control character, names no program a rule can name.
	if len(args) < 2 || args[0] == "" || !writable(args[:1]) || strings.Contains(args[0], "=") {
		return
	}
	// The program must be named literally. A command named at run time is a
	// text Run returns, and behind a wrapper such a name is not read (ADR-033,
	// "Limits").
	if w, ok := pos.get(keyOf(at)); ok {
		program := shellparse.StripExecWrappers(args)
		if len(program) == 0 || !slices.Contains(w.literals, program[0]) {
			return
		}
	}
	line := commandLine(args)
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.operands
	if s.closed || s.stop != "" || o.seen[line] || len(o.lines) >= MaxOperandCommands || o.bytes+len(line) > MaxOperandBytes {
		return
	}
	o.seen[line] = true
	o.bytes += len(line)
	o.lines = append(o.lines, line)
}

// literalWords are the words of args that are literal, without their quotes, or
// nil when all of them are.
func literalWords(args []*syntax.Word) []string {
	var words []string
	for _, w := range args {
		if isQuotedLiteral(w) {
			if v, err := expand.Literal(nil, w); err == nil {
				words = append(words, v)
			}
		}
	}
	if len(words) == len(args) {
		return nil
	}
	return words
}

// recordsBuiltin reports whether a call to the builtin name is recorded where
// it is called. The rest reach exec (command, exec), run their arguments as
// text that Run returns (eval, trap), or only print, read or test.
func recordsBuiltin(name string) bool {
	switch name {
	case "command", "builtin", "exec", "eval", "trap":
		return false
	}
	return interp.IsBuiltin(name) && !dataBuiltins[name]
}

// commandLine writes args as a command line. Reconstruct writes one for every
// rule; this one also keeps an option an option (a quoted `'--exclude=*.x'` is
// read as an operand, which would switch a rule's flags_none off), and says
// which part of a word is Unknown.
func commandLine(args []string) string {
	words := make([]string, len(args))
	for i, a := range args {
		switch {
		case a == "-" || a == "--" || a == "~":
			words[i] = a
		case strings.HasPrefix(a, "~/"):
			words[i] = "~/" + quoteRest(a[2:])
		case i > 0 && strings.HasPrefix(a, "--"):
			if name, value, ok := strings.Cut(a[2:], "="); ok {
				words[i] = "--" + quoteRest(name) + "=" + quoteRest(value)
			} else {
				words[i] = "--" + quoteRest(name)
			}
		case i > 0 && strings.HasPrefix(a, "-"):
			// The letter stays outside the quotes, as people write it.
			n := 1
			if len(a) > 1 && syntax.ValidName(a[1:2]) {
				n = 2
			}
			words[i] = a[:n] + quoteRest(a[n:])
		default:
			words[i] = quoteWord(a)
		}
	}
	return strings.Join(words, " ")
}

// quoteRest is quoteWord for the end of a word: nothing for an empty one.
func quoteRest(s string) string {
	if s == "" {
		return ""
	}
	return quoteWord(s)
}

func quoteWord(s string) string {
	if strings.Contains(s, Unknown) {
		parts := strings.Split(s, Unknown)
		for i, p := range parts {
			parts[i] = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(p)
		}
		return `"` + strings.Join(parts, unknownWord) + `"`
	}
	q, err := syntax.Quote(s, syntax.LangBash)
	if err != nil {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return q
}

// shellSet are the variables the interpreter sets on its own.
var shellSet = map[string]bool{"PWD": true, "OLDPWD": true, "IFS": true, "OPTIND": true, "UID": true, "EUID": true, "GID": true}

// prepare readies f, a text the operand run is about to interpret: it notes the
// variables f reads, and makes a file test in `[[ ]]` ask only whether the
// file exists (fileTestArgs does the same for `test` and `[`).
func (o *operandLog) prepare(f *syntax.File) {
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.UnaryTest:
			if n.Op == syntax.TsRegFile || n.Op == syntax.TsNoEmpty {
				n.Op = syntax.TsExists
			}
		case *syntax.ParamExp:
			if n.Param == nil || !syntax.ValidName(n.Param.Value) || shellSet[n.Param.Value] {
				break
			}
			if n.Exp != nil && n.Exp.Word != nil && len(n.Exp.Word.Parts) > 0 {
				switch n.Exp.Op {
				case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
					o.defaulted[n.Param.Value] = true
				}
			}
			o.unset[n.Param.Value] = true
		}
		return true
	})
}

// fileTestArgs is args, a call to test or [, with -f and -s asked as -e.
func fileTestArgs(args []string) []string {
	args = slices.Clone(args)
	for i, a := range args {
		if a == "-f" || a == "-s" {
			args[i] = "-e"
		}
	}
	return args
}

// environ is the environment a runner of s starts with.
func (s *session) environ() expand.Environ {
	env := expand.ListEnviron(Env...)
	if s.operands == nil {
		return env
	}
	return unsetReadsUnknown{env, s}
}

// unsetReadsUnknown is an environment in which a variable the command reads
// and nothing sets holds Unknown.
type unsetReadsUnknown struct {
	expand.Environ
	s *session
}

func (e unsetReadsUnknown) Get(name string) expand.Variable {
	v := e.Environ.Get(name)
	if v.IsSet() {
		return v
	}
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	if o := e.s.operands; o.unset[name] && !o.defaulted[name] {
		return expand.Variable{Set: true, Kind: expand.String, Str: Unknown}
	}
	return v
}

// params are the options and parameters a runner of s starts with. noglob:
// nothing on the fake filesystem matches a glob, so it would only cost a
// pattern compile no budget sees (account.go).
func (s *session) params(depth int) []string {
	if s.operands == nil || depth == 0 {
		return []string{"-f"}
	}
	params := []string{"-f", "--"}
	for range 9 {
		params = append(params, Unknown)
	}
	return params
}
