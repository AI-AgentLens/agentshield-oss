package shellparse

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Bounds on ShellPrograms. A here-document can be used many times
// (`eval "$V$V$V"`), so what is built is bounded, not only what is read. Steps
// are the words read, for the whole command: variables that hold nothing build
// no bytes, and three lines of `B="$A$A…"` would read them a billion times.
const (
	maxSubstitutedPrograms     = 8
	maxLiteralPrograms         = 64
	maxSubstitutedProgramBytes = 64 << 10
	maxSubstitutedProgramSteps = 1024
)

// ShellPrograms returns the programs command hands to a shell as text, each
// once, rebuilt as the shell receives them. substituted holds the ones with the
// output of `$(cat <<'EOF' … EOF)` in them (#5590):
//
//   - `bash -c "$(cat <<'EOF' … EOF)"`, any sh-family shell, behind wrappers;
//   - `eval "$(cat <<'EOF' … EOF)"`;
//   - `V=$(cat <<'EOF' … EOF)` and then `eval "$V"` or `bash -c "$V"`.
//
// The dry run answers an external cat with an Unknown line, so it recovers
// nothing here, and a rule that reads the parsed command never saw the program.
// ExecutedText returns the here-document to the text rules only.
//
// # Why it is rebuilt
//
// `eval "echo '$(cat <<'EOF' … EOF)'"` prints the here-document and does not run
// it. So the here-document alone is not evidence. The whole word is: every part
// of it has to be known, and what is returned is the word's value. One unknown
// part (`$X`, `$(date)`, a pipeline in the substitution) and there is no
// program. Python and the other interpreters are left out: their programs are not
// shell text.
//
// A text returned is an additional reading, never a replacement.
//
// literal holds the others: every part is written out, or is a variable that
// holds such a word (#5555). The dry run finds them itself when it reaches the
// call. It does not in a branch it does not take, in a function nothing calls,
// or past its own limit of eight.
func ShellPrograms(command string) (substituted, literal []string) {
	if !strings.Contains(command, "-") && !strings.Contains(command, "eval") {
		return nil, nil
	}
	file := parseBashFile(command)
	if file == nil {
		return nil, nil
	}
	assigned, steps := assignedWords(file), maxSubstitutedProgramSteps
	add := func(words []*syntax.Word) {
		b := programBuilder{assigned: assigned, steps: &steps}
		for i, w := range words {
			if i > 0 {
				b.WriteByte(' ')
			}
			if !b.word(w) {
				return
			}
		}
		out, limit := &literal, maxLiteralPrograms
		if b.heredoc {
			out, limit = &substituted, maxSubstitutedPrograms
		}
		if text := strings.TrimSpace(b.String()); text != "" && len(*out) < limit && !slices.Contains(*out, text) {
			*out = append(*out, text)
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			add(shellProgramWords(call))
		}
		return true
	})
	return substituted, literal
}

// shellProgramWords returns the words that hold the program call hands to a
// shell: eval's arguments, or the argument of a shell's -c. nil for any other
// command.
func shellProgramWords(call *syntax.CallExpr) []*syntax.Word {
	words := make([]string, len(call.Args))
	for i, a := range call.Args {
		words[i] = WordToString(a)
	}
	// StripExecWrappers returns a suffix (collectExecutedSubstitutions).
	k := len(words) - len(StripExecWrappers(words))
	if k < 0 || k >= len(words) {
		return nil
	}
	name, args := NormalizeExecName(words[k]), words[k+1:]
	if name == "eval" {
		if slices.ContainsFunc(words[:k], startsAProgram) {
			return nil // sudo and env look for a program of that name
		}
		if len(args) > 0 && args[0] == "--" {
			k++
		}
		return call.Args[k+1:]
	}
	if strings.Contains(name, "/") && !strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "~/") {
		return nil // ./bash is a file of the project, as every other reader says
	}
	if !IsShellInterpreter(path.Base(name)) {
		return nil
	}
	for i, w := range args {
		if !strings.HasPrefix(w, "-") {
			return nil // a script file, or an option's value: not read
		}
		if isInlineProgramFlag(w, true) && i+1 < len(args) {
			return call.Args[k+i+2 : k+i+3]
		}
	}
	return nil
}

// startsAProgram reports whether a word in front of eval keeps it from being the
// builtin: any word but command, builtin and zsh's own (noglob, nocorrect, -).
func startsAProgram(w string) bool {
	switch w = NormalizeExecName(w); w {
	case "command", "builtin", "--", "-p":
		return false
	}
	return !isShellWord(w)
}

// programBuilder writes the value of words whose every part is known.
type programBuilder struct {
	strings.Builder
	assigned map[string][]*syntax.Assign
	steps    *int // words left to read
	heredoc  bool // a here-document's text is in it
	value    bool // an assignment's value: the shell does not split it into words
}

// put adds text, and reports false once the program is past its bound.
func (b *programBuilder) put(text string) bool {
	if b.Len()+len(text) > maxSubstitutedProgramBytes {
		return false
	}
	b.WriteString(text)
	return true
}

func (b *programBuilder) word(w *syntax.Word) bool {
	if *b.steps--; *b.steps < 0 {
		return false
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsRune(p.Value, '\\') || !b.put(p.Value) {
				return false
			}
		case *syntax.SglQuoted:
			if p.Dollar || !b.put(p.Value) {
				return false
			}
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if lit, ok := q.(*syntax.Lit); ok {
					if !b.put(unescapeDoubleQuoted.Replace(lit.Value)) {
						return false
					}
				} else if !b.expansion(q, true) {
					return false
				}
			}
		default:
			if !b.expansion(part, false) {
				return false
			}
		}
	}
	return true
}

// expansion adds the text of `$(cat <<'EOF' … EOF)`, or of a variable that was
// assigned one. Outside quotes the shell splits it into words, which eval joins
// with one space.
func (b *programBuilder) expansion(part syntax.WordPart, quoted bool) bool {
	var text string
	switch p := part.(type) {
	case *syntax.CmdSubst:
		var ok bool
		if text, ok = heredocOutput(p); !ok {
			return false
		}
		b.heredoc = true
	case *syntax.ParamExp:
		if !isPlainParam(p) {
			return false
		}
		value := b.valueAt(p)
		inner := programBuilder{assigned: b.assigned, steps: b.steps, value: true}
		if value == nil || !inner.word(value) {
			return false
		}
		text, b.heredoc = inner.String(), b.heredoc || inner.heredoc
	default:
		return false
	}
	if !quoted && !b.value {
		text = strings.Join(strings.Fields(text), " ")
	}
	return b.put(text)
}

// valueAt returns the word the variable of p holds there: the last assignment
// written before it, nil when there is none or it is not a plain `x=word`.
func (b *programBuilder) valueAt(p *syntax.ParamExp) *syntax.Word {
	var last *syntax.Assign
	for _, a := range b.assigned[p.Param.Value] {
		if a.Pos().Offset() < p.Pos().Offset() {
			last = a
		}
	}
	if last == nil || last.Append || last.Naked || last.Index != nil || last.Array != nil {
		return nil
	}
	return last.Value
}

// assignedWords lists the assignments of each variable in the order written:
// `x=…` on its own and those of export, local, declare, readonly and typeset.
func assignedWords(file *syntax.File) map[string][]*syntax.Assign {
	assigned := map[string][]*syntax.Assign{}
	record := func(as []*syntax.Assign) {
		for _, a := range as {
			if a != nil && a.Name != nil {
				assigned[a.Name.Value] = append(assigned[a.Name.Value], a)
			}
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				record(n.Assigns)
			}
		case *syntax.DeclClause:
			record(n.Args)
		}
		return true
	})
	return assigned
}

// isPlainParam reports whether p is `$x` or `${x}`: the value, unchanged.
func isPlainParam(p *syntax.ParamExp) bool {
	return p.Param != nil && !p.Excl && !p.Length && !p.Width && !p.IsSet && p.NestedParam == nil &&
		p.Index == nil && len(p.Modifiers) == 0 && p.Slice == nil && p.Repl == nil && p.Names == 0 && p.Exp == nil
}

// heredocOutput returns what a substitution prints when all it does is copy a
// here-document: one cat with no file and no option that changes the text, whose
// only redirection is the here-document.
func heredocOutput(sub *syntax.CmdSubst) (string, bool) {
	if len(sub.Stmts) != 1 {
		return "", false
	}
	st := sub.Stmts[0]
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || st.Background || st.Coprocess || st.Negated || len(st.Redirs) != 1 || len(call.Args) == 0 || !emitsItsTextToStdout(call) {
		return "", false
	}
	words := peelExecWrappers(callWordsDequoted(call))
	if path.Base(NormalizeExecName(words[0])) != "cat" {
		return "", false // echo and printf do not print their stdin
	}
	r := st.Redirs[0]
	if r.Op != syntax.Hdoc && r.Op != syntax.DashHdoc || r.N != nil || r.Hdoc == nil {
		return "", false
	}
	text, ok := staticWordText(r.Hdoc)
	if !ok {
		return "", false // the shell expands something in it
	}
	if r.Word.Lit() != "" && !strings.Contains(r.Word.Lit(), `\`) {
		text = unescapeHeredoc.Replace(text) // a bare delimiter
	}
	return strings.TrimRight(text, "\n"), true
}

// The backslashes a shell removes inside double quotes, and in a here-document
// with a bare delimiter.
var (
	unescapeDoubleQuoted = strings.NewReplacer(`\\`, `\`, `\$`, `$`, "\\`", "`", `\"`, `"`, "\\\n", "")
	unescapeHeredoc      = strings.NewReplacer(`\\`, `\`, `\$`, `$`, "\\`", "`", "\\\n", "")
)
