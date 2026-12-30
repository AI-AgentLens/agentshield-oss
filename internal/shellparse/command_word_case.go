package shellparse

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// FoldCommandWordCase returns cmd with the ASCII letters of every static
// command word lowered, in place, and "" when that changes nothing (the no-op
// sentinel the normalizers here use). It is the program-word half of the
// case-insensitive filesystem reading (#5379; #4194 is the path half,
// pathnorm.FoldPathCase).
//
// # Why
//
// macOS's default volume (APFS) and NTFS are case-insensitive, and the shell
// finds a program by opening `<dir>/<word>` for each directory on $PATH. So
// on a stock Mac `RM -rf /` runs /bin/rm, `| SH` runs /bin/sh and `GIT push`
// runs /usr/bin/git. Every layer that reads the program name compares it as
// written (regex literals, structural `executable`, the pipe-to-interpreter
// checks, NormalizeExecName), so before #5379 a program name with one
// capital letter decided AUDIT with no rule.
//
// # Which words
//
// The word each simple command runs, found the way the parser finds it:
// the first word (assignments are not in CallExpr.Args), every exec wrapper
// that word starts (`sudo`, `env`, `command`, `nice`, … — ExecWrappers) and
// the word the last wrapper runs. A wrapper is recognised on its lowered
// spelling, so `SUDO RM` folds both words. A pipeline stage, a statement
// after a separator and a command inside a substitution are simple commands
// of their own, so the walk reaches them.
//
// Only a static word is folded: every part a plain literal, a single-quoted
// span or a double-quoted span of plain literals. A word with an expansion,
// an ANSI-C or locale quote (where `\E` and `\e`, `\U` and `\u` differ) or a
// glob character is left as written, and so are:
//   - a word starting with `~`: the user name in `~USER/bin/x` is not a
//     program name, and pathnorm.FoldPathCase folds the path after it;
//   - a word whose lowered spelling is a shell reserved word (`IF` → `if`):
//     lowering it would change how the text parses, not which program runs.
//     `time` is the exception: on macOS `TIME` is /usr/bin/time, and read
//     as the keyword it still runs its operand.
//
// A builtin spelled in another case (`EVAL`, `CD`) is not a builtin to the
// shell; it is looked up on $PATH. Reading it as the builtin costs at most a
// stricter decision on a command that fails or runs the POSIX shim macOS
// ships for it (/usr/bin/cd and kin). On a case-sensitive Linux volume a
// word with a capital letter names a different file, which almost never
// exists ("command not found"), so the reading changes nothing a real
// command does there either.
//
// The fold edits the bytes of each word in place and keeps every other byte,
// separators included, so the result has cmd's length and its offsets. Of a
// command the bash parser rejects only the first word is read
// (foldLeadingProgramWordCase).
//
// Not read: the shell source a carrier hands to a shell (`bash -c '…'`,
// `runuser -c '…'`), which is one quoted word here, and an emitter piped
// into a shell. TestCaseFoldProgramWordParity budgets what that leaves.
//
// A caller evaluates this reading IN ADDITION to the text as written, never
// instead of it (policy.Engine.EvaluateCaseFold): it can only add a match.
func FoldCommandWordCase(cmd string) string {
	folded, _ := FoldCommandWordCaseBuiltins(cmd)
	return folded
}

// FoldCommandWordCaseBuiltins is FoldCommandWordCase, and whether a word it
// lowered is a builtin in lower case only (shellStateBuiltins). The folded
// text then runs something the command does not, so a rule that matches it is
// a reason to be stricter and not a fact about the command.
func FoldCommandWordCaseBuiltins(cmd string) (folded string, builtin bool) {
	if !hasUpperASCII(cmd) {
		return "", false
	}
	file := parseBashFile(cmd)
	if file == nil {
		folded = foldLeadingProgramWordCase(cmd)
		if words := strings.Fields(folded); len(words) > 0 {
			builtin = namesShellBuiltin(words[0])
		}
		return folded, builtin
	}
	b := []byte(cmd)
	changed := false
	fold := func(w *syntax.Word) {
		if !caseFoldableCommandWord(w, cmd) {
			return
		}
		start, end := int(w.Pos().Offset()), int(w.End().Offset())
		if start < 0 || end > len(b) || start >= end {
			return
		}
		lowered := false
		for i := start; i < end; i++ {
			if c := b[i]; c >= 'A' && c <= 'Z' {
				b[i] = c + ('a' - 'A')
				lowered = true
			}
		}
		if lowered {
			changed = true
			builtin = builtin || namesShellBuiltin(NormalizeExecName(WordToString(w)))
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			for _, i := range caseFoldCommandWordIndexes(call, cmd) {
				fold(call.Args[i])
			}
		}
		return true
	})
	if !changed {
		return "", false
	}
	return string(b), builtin
}

// namesShellBuiltin reports whether name, a dequoted command word, is a
// shellStateBuiltins name in any case, on its own or behind a path (`./SET`).
func namesShellBuiltin(name string) bool {
	return shellStateBuiltins[pathnorm.FoldASCII(name[strings.LastIndexByte(name, '/')+1:])]
}

// PathNamesShellBuiltin reports whether a program cmd runs, at any depth a
// carrier or an emitter hands to a shell, is spelled as an absolute or
// home-anchored path (CommandSegment.Program) that ends in a builtin's name
// (`/opt/x/bin/set`). A shell never finds a builtin by a path:
// such a word runs a file, and reading it as the builtin reads something the
// command does not run.
func PathNamesShellBuiltin(cmd string) bool {
	if !strings.Contains(cmd, "/") {
		return false
	}
	if ParsedPathNamesShellBuiltin(Parse(cmd, 2)) {
		return true
	}
	for _, body := range ExecutedText(cmd) {
		if ParsedPathNamesShellBuiltin(Parse(body, 2)) {
			return true
		}
	}
	return false
}

// ParsedPathNamesShellBuiltin reports whether ProgramView gives a segment of p,
// at any depth, a builtin's name in place of a path.
func ParsedPathNamesShellBuiltin(p *ParsedCommand) bool {
	if p == nil {
		return false
	}
	for _, seg := range p.Segments {
		if seg.Program != seg.Executable && namesShellBuiltin(seg.Program) {
			return true
		}
	}
	return slices.ContainsFunc(p.Subcommands, ParsedPathNamesShellBuiltin)
}

// WrappedShellBuiltins counts the programs of p, at any depth, that carry a
// builtin's name behind an exec wrapper (`nice source f`). The parser takes the
// wrapper off and shows the builtin, but the wrapper runs a file by that name.
func WrappedShellBuiltins(p *ParsedCommand) int {
	if p == nil {
		return 0
	}
	n := 0
	for _, seg := range p.Segments {
		if seg.Wrapped && namesShellBuiltin(seg.Program) {
			n++
		}
	}
	for _, sub := range p.Subcommands {
		n += WrappedShellBuiltins(sub)
	}
	return n
}

// foldLeadingProgramWordCase is FoldCommandWordCase for a text the bash
// parser rejects (a here-document with no body, `CAT > Jenkinsfile <<'EOF'`;
// a zsh glob qualifier): it lowers the first word, the executable position of
// the whole command, when that word is a plain program name (letters, digits,
// `_ . + -`) followed by a blank or the end, and not a reserved word. Every
// other byte is kept. A parse failure is not "nothing to fold" (#3211); this
// reads the one word whose position is known without a parse.
func foldLeadingProgramWordCase(cmd string) string {
	start := 0
	for start < len(cmd) && (cmd[start] == ' ' || cmd[start] == '\t') {
		start++
	}
	end := start
	for end < len(cmd) && isPlainProgramNameByte(cmd[end], end == start) {
		end++
	}
	if end == start || (end < len(cmd) && cmd[end] != ' ' && cmd[end] != '\t' && cmd[end] != '\n') {
		return ""
	}
	word := cmd[start:end]
	lower := pathnorm.FoldASCII(word)
	if lower == word || caseFoldReservedWords[lower] {
		return ""
	}
	return cmd[:start] + lower + cmd[end:]
}

func isPlainProgramNameByte(c byte, first bool) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		return true
	case c == '.' || c == '+' || c == '-':
		return !first
	}
	return false
}

// caseFoldCommandWordIndexes returns the indexes into call.Args of the words
// FoldCommandWordCase reads as program names: Args[0], every exec wrapper it
// peels and the word the last one runs. It is execWrapperHops with each
// wrapper recognised on its lowered spelling, so the walk agrees with the
// one the parser makes of the folded text.
func caseFoldCommandWordIndexes(call *syntax.CallExpr, text string) []int {
	idx := []int{0}
	if len(call.Args) < 2 {
		return idx
	}
	name := func(i int) string {
		w := WordToString(call.Args[i])
		if caseFoldableCommandWord(call.Args[i], text) {
			w = pathnorm.FoldASCII(w)
		}
		return w
	}
	// Most simple commands start with no wrapper: decide that from the
	// word's own bytes, without printing it (this runs on every simple
	// command of every text the case-fold layer reads).
	if src, ok := wordSource(call.Args[0], text); !ok || !isExecWrapper(pathnorm.FoldASCII(src)) {
		return idx
	}
	first := name(0)
	if !isExecWrapper(first) {
		return idx
	}
	words := make([]string, len(call.Args))
	for i, a := range call.Args {
		words[i] = WordToString(a)
	}
	words[0] = first
	target := 0
	for target < len(words)-1 {
		if target > 0 {
			words[target] = name(target)
		}
		if !isExecWrapper(words[target]) {
			break
		}
		next := target + wrapperTargetIndex(words[target:])
		if next >= len(words) {
			break
		}
		target = next
		idx = append(idx, target)
	}
	return idx
}

// wordSource is w's own text in text, and false when its offsets do not
// address text.
func wordSource(w *syntax.Word, text string) (string, bool) {
	if w == nil {
		return "", false
	}
	start, end := int(w.Pos().Offset()), int(w.End().Offset())
	if start < 0 || end > len(text) || start >= end {
		return "", false
	}
	return text[start:end], true
}

// caseFoldableCommandWord reports whether w is a static word with a capital
// ASCII letter that FoldCommandWordCase may lower (see its doc comment).
func caseFoldableCommandWord(w *syntax.Word, text string) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	src, ok := wordSource(w, text)
	if !ok {
		return false
	}
	if !hasUpperASCII(src) || src[0] == '~' {
		return false
	}
	var value strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[") {
				return false // a glob: the shell matches it case-sensitively
			}
			value.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return false
			}
			value.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return false
			}
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return false
				}
				value.WriteString(lit.Value)
			}
		default:
			return false
		}
	}
	return !caseFoldReservedWords[pathnorm.FoldASCII(NormalizeExecName(value.String()))]
}

// caseFoldReservedWords are bash's and zsh's reserved words, minus `time`
// (see FoldCommandWordCase). Lowering a capitalised one would turn a command
// word into syntax.
var caseFoldReservedWords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"case": true, "esac": true, "for": true, "select": true, "while": true,
	"until": true, "do": true, "done": true, "in": true, "function": true,
	"coproc": true, "foreach": true, "end": true,
}

// shellStateBuiltins are the builtins of bash and zsh whose act is on the shell
// that runs them: its variables, options, functions, jobs, directory or input.
// A shell knows them in lower case only. In capitals the word is looked up on
// $PATH, which holds no such program, or on macOS the POSIX shim (/usr/bin/cd,
// alias, read and kin), a child process that changes nothing in the shell.
//
// Not listed: a builtin that is also a program doing the same thing (echo,
// printf, test, kill, pwd, true, false, command, time). In capitals that
// program runs on a case-insensitive volume.
var shellStateBuiltins = map[string]bool{
	".": true, "alias": true, "autoload": true, "bg": true, "bind": true,
	"break": true, "builtin": true, "caller": true, "cd": true,
	"compgen": true, "complete": true, "compopt": true, "continue": true,
	"declare": true, "dirs": true, "disown": true, "emulate": true,
	"enable": true, "eval": true, "exec": true, "exit": true, "export": true,
	"fc": true, "fg": true, "getopts": true, "hash": true, "history": true,
	"jobs": true, "let": true, "local": true, "logout": true, "mapfile": true,
	"popd": true, "pushd": true, "read": true, "readarray": true,
	"readonly": true, "return": true, "set": true, "setopt": true,
	"shift": true, "shopt": true, "source": true, "suspend": true,
	"times": true, "trap": true, "typeset": true, "ulimit": true,
	"umask": true, "unalias": true, "unset": true, "unsetopt": true,
	"wait": true, "zmodload": true, "zstyle": true,
}

func hasUpperASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}
