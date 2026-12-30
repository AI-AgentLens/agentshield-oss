package shellparse

import (
	"path"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"mvdan.cc/sh/v3/syntax"
)

// The reasons UnreadEnv gives, one per spelling of ADR-044's "Not covered"
// list. They go into a record's note, so they are fixed text: never a word of
// the command.
const (
	EnvUnreadOperand = "the first operand of env, or its program, holds an expansion"
	EnvUnreadOption  = "env has an option the reading does not cover"
	EnvUnreadSplit   = "env has a split-string value the reading does not cover"
	EnvUnreadStarted = "env is started by xargs or find"
	EnvUnreadZsh     = "env is on a line only zsh parses"
)

// UnreadEnv says why the engine has no reading of what an env in command runs
// (one of the EnvUnread constants), or "" when there is no such env (#5587,
// ADR-048). It is the other half of EnvAssignmentPrefix, which returns "" in
// three cases that differ:
//
//   - no command word is env: "" here too;
//   - env is read, or env runs nothing: it only prints, or its program is a
//     word only a shell knows (shellOnlyWord). "" here too;
//   - env runs something that the reading cannot name: a reason.
//
// It walks the same words with the same helpers, so a spelling that
// EnvAssignmentPrefix learns to read stops being unread here.
//
// A program whose word holds an expansion is unread however it is quoted: `env
// "$X" prog` runs prog with an assignment when X holds one. EnvAssignmentPrefix
// takes a quoted one for the program, which can only raise a decision; here
// the question is whether an ALLOW is safe, and it is not.
//
// Text inside a carrier (`bash -c 'env …'`) is not looked at: the dry run
// recovers it and it is asked about on its own.
func UnreadEnv(command string) string {
	if !mayRunThroughEnv(command) {
		return ""
	}
	file, started := parseBashFile(command), ""
	if file == nil {
		// No reading of env is made on the zsh reading's text, so there every
		// env that runs something is unread.
		zsh := ZshReading(command)
		if zsh == "" {
			return "" // no parse at all: nothing says that env is a command word
		}
		if file, started = parseBashFile(zsh), EnvUnreadZsh; file == nil {
			return ""
		}
	}
	return unreadEnvIn(file, started, 0)
}

func unreadEnvIn(file *syntax.File, started string, depth int) (reason string) {
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && reason == "" {
			abandon.Checkpoint()
			reason = unreadEnvCall(call.Args, started, depth)
		}
		return reason == ""
	})
	return reason
}

// unreadEnvCall is UnreadEnv for one simple command. started is why an env
// that the reading would cover is unread here all the same, or "".
func unreadEnvCall(args []*syntax.Word, started string, depth int) string {
	words := make([]string, len(args))
	for i, w := range args {
		words[i] = WordToString(w)
	}
	for i := 0; i < len(args); {
		switch name := path.Base(NormalizeExecName(words[i])); {
		case isEnvWord(words[i]):
			prog, stop := envOperandsStart(words, i)
			switch stop {
			case envStopNothing:
				if started == EnvUnreadStarted && prog >= len(args) {
					return started // xargs appends what env runs
				}
				return ""
			case envStopOption:
				return EnvUnreadOption
			case envStopSplit:
				return unreadSplitString(args, words, prog, started, depth)
			}
			for prog < len(args) && holdsLiteralEquals(args[prog]) {
				prog++
			}
			if prog >= len(args) {
				if started == EnvUnreadStarted {
					return started
				}
				return ""
			}
			if holdsExpansion(args[prog]) {
				return EnvUnreadOperand
			}
			if shellOnlyWord(words[prog]) {
				return ""
			}
			if started != "" {
				return started
			}
			i = prog
		case name == "xargs":
			started = EnvUnreadStarted
			i += wrapperTargetIndex(words[i:])
		case name == "find" || name == "gfind":
			return unreadEnvInFind(args, words, i, depth)
		case isExecWrapper(words[i]):
			i += wrapperTargetIndex(words[i:])
		default:
			return ""
		}
	}
	return ""
}

// unreadEnvInFind asks unreadEnvCall about each command find runs: the words
// from -exec, -execdir, -ok or -okdir to the `;` or `+` that ends it.
func unreadEnvInFind(args []*syntax.Word, words []string, i, depth int) string {
	for i++; i < len(args); i++ {
		switch pathnorm.StripShellQuotes(words[i]) {
		case "-exec", "-execdir", "-ok", "-okdir":
		default:
			continue
		}
		end := i + 1
		for end < len(args) {
			if w := pathnorm.StripShellQuotes(words[end]); w == ";" || w == "+" {
				break
			}
			end++
		}
		if r := unreadEnvCall(args[i+1:end], EnvUnreadStarted, depth); r != "" {
			return r
		}
		i = end
	}
	return ""
}

// unreadSplitString is unreadEnvCall at env's split-string option, args[at].
// The value is a command line of env's own, and the carrier table reads it as
// shell source (shellSourceFlags). That is the whole of what runs when the
// option stands on its own, the value is known text and nothing follows it;
// the value is then asked about as the command line `env <value>` is.
func unreadSplitString(args []*syntax.Word, words []string, at int, started string, depth int) string {
	value := ""
	switch opt := pathnorm.StripShellQuotes(words[at]); {
	case (opt == "-S" || opt == "--split-string") && at == len(args)-2:
		value = words[at+1]
	case strings.HasPrefix(words[at], "--split-string=") && at == len(args)-1:
		value = strings.TrimPrefix(words[at], "--split-string=")
	default:
		return EnvUnreadSplit
	}
	text, ok := resolveWordValue(value)
	if !ok && !strings.ContainsAny(value, "'\"\\$`") {
		text, ok = value, true // a bare word is its own value
	}
	if !ok || depth >= maxInlineDepth {
		return EnvUnreadSplit
	}
	file := parseBashFile("env " + text)
	if file == nil {
		return EnvUnreadSplit
	}
	return unreadEnvIn(file, started, depth+1)
}

// holdsExpansion reports whether any of the word is something the shell
// computes, quoted or not.
func holdsExpansion(w *syntax.Word) bool {
	for _, p := range w.Parts {
		switch p := p.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if _, literal := q.(*syntax.Lit); !literal {
					return true
				}
			}
		default:
			return true
		}
	}
	return false
}
