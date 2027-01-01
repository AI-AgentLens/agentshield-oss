package shellparse

import (
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"mvdan.cc/sh/v3/syntax"
)

// maxUnparsedRestarts bounds how often UnparsedReading starts the parser
// again. Every restart reads at most the rest of the text, so the bound is on
// parses; statements past it are not read, as none were before #5613.
const maxUnparsedRestarts = 256

// maxUnparsedDepth bounds the recursion into the `$(...)` of a statement that
// does not parse.
const maxUnparsedDepth = 3

// UnparsedReading returns the statements of a command that neither the bash
// nor the zsh parser accepts, one per line, as text the bash parser reads
// (#5613). It returns "" when either parser accepts the command, or when no
// statement is found.
//
// # Why
//
// ZshReading (#4598) needs the zsh parser to accept the text. mvdan.cc/sh
// v3.14.1 rejects zsh's short loops, `repeat N do`, the brace forms of `if`,
// `while` and `for`, `always`, and an anonymous function with arguments, so one
// harmless statement of that kind switched every parsed rule off for the whole
// command: 454 of 481 rows of the corpus that BLOCK through parsed rules only
// decided AUDIT. bash has the same hole without zsh. It runs a script line by
// line, so a broken last line does not stop the lines before it.
//
// # The reading
//
// The parser reads statements until its first error, and those are kept as
// written. From the statement it stopped at, the text is cut at the places
// where a shell can start a command: after a separator, a brace or a closing
// parenthesis, and after a reserved word that a command follows. The parser
// starts again at the next cut. This knows where commands can start, not which
// compound forms exist, so a form nobody listed is read the same way.
//
// A heredoc without its delimiter line is closed at the end of the text, as the
// shells do (closeHeredocs).
//
// Cuts are never made inside quotes, comments or a heredoc body, so text that
// is data stays data. An unclosed quote runs to the end of the text, and
// nothing after it is read.
//
// # The guarantee lives with the caller
//
// Like ZshReading this is a SECOND reading: policy.Engine.EvaluateZshReading
// keeps its result only when it is strictly more restrictive. It can name a
// statement the shell would not reach (bash runs nothing on a line it rejects),
// so it must never replace the reading of the command as written.
//
// # What it does not reach
//
//   - A pipe into or out of a compound statement that does not parse: each
//     side is read, the pipe between them is not.
//   - A subshell written `((a); (b))`, which is taken for arithmetic.
//   - Text inside a carrier's quoted payload (`zsh -c '...'`), as ZshReading.
//   - Anything past maxUnparsedRestarts.
func UnparsedReading(command string) string {
	reading, unparsed := ZshOrUnparsedReading(command)
	if !unparsed {
		return ""
	}
	return reading
}

// unparsedReadingOf is UnparsedReading for a command both parsers reject.
func unparsedReadingOf(command string) (reading string) {
	defer func() {
		if p := recover(); p != nil {
			rethrowChainBound(p)
			reading = ""
		}
	}()
	if closed := closeHeredocs(command); closed != "" {
		return closed
	}
	u := unparsedReader{left: maxUnparsedRestarts}
	u.read(command, 0)
	out := strings.Join(u.stmts, "\n")
	if out == "" || !parsesAsBash(out) {
		return ""
	}
	return out
}

type unparsedReader struct {
	stmts []string
	left  int
}

func (u *unparsedReader) read(text string, depth int) {
	for pos := 0; u.left > 0; {
		for pos < len(text) && strings.IndexByte(" \t\r\n;&|", text[pos]) >= 0 {
			pos++
		}
		if pos == len(text) {
			return
		}
		u.left--
		abandon.Checkpoint()
		stmts, err := ParseStmtsUntilError(text[pos:])
		if err != nil && len(stmts) > 0 {
			// The last one may be the statement the error is in.
			if last := stmts[len(stmts)-1]; !parsesAsBash(stmtSource(text[pos:], last)) {
				stmts = stmts[:len(stmts)-1]
			}
		}
		u.keepRun(text[pos:], stmts)
		if err == nil {
			return
		}
		if n := len(stmts); n > 0 {
			pos += stmtWindowEnd(text[pos:], stmts[n-1])
		}
		cut := nextUnparsedCut(text, pos)
		u.add(text[cut.start:cut.at])
		if depth < maxUnparsedDepth {
			for _, body := range cut.substitutions {
				u.read(body, depth+1)
			}
		}
		pos = cut.next
	}
}

// add keeps src when it parses as bash, as written or with #3211's obfuscating
// backslashes folded (`export FO\O=1` is `FOO` to both shells).
func (u *unparsedReader) add(src string) bool {
	if src = strings.TrimSpace(src); src == "" {
		return false
	}
	if !parsesAsBash(src) {
		folded, changed := pathnorm.FoldObfuscatingBackslashesUnquoted(src)
		if !changed || !parsesAsBash(folded) {
			folded = closeHeredocs(src)
		}
		if folded == "" {
			return false
		}
		src = folded
	}
	u.stmts = append(u.stmts, src)
	return true
}

// keepRun adds statements the parser read one after another, as one piece of
// the text with their own separators, so a rule that reads two of them together
// still can. A statement with a zsh group word in it is broken there and added
// alone.
func (u *unparsedReader) keepRun(text string, stmts []*syntax.Stmt) {
	from := 0
	flush := func(to int) {
		if from >= to {
			return
		}
		run := stmts[from:to]
		last := run[len(run)-1]
		end := max(stmtWindowEnd(text, last), min(zshOffset(last.End()), len(text)))
		if !u.add(text[zshOffset(run[0].Pos()):end]) {
			for _, s := range run {
				u.add(stmtSource(text, s))
			}
		}
	}
	for i, s := range stmts {
		cuts := zshGroupWords(s)
		if len(cuts) == 0 {
			continue
		}
		flush(i)
		from = i + 1
		u.add(applyZshEdits(stmtSource(text, s), cuts, zshOffset(s.Pos())))
	}
	flush(len(stmts))
}

// zshGroupWords returns the edits that turn the words of s that zsh reads as
// grouping, and the bash parser as arguments, into statement breaks. In zsh a
// bare `{` or `}` opens or closes a group wherever it stands (`{ rm x }`,
// `always { rm x }`), and `repeat N` takes a `do`. A last `}` is only removed, so
// the pipe or redirect after the group still belongs to the command in it.
func zshGroupWords(s *syntax.Stmt) []zshEdit {
	stop := "\n"
	syntax.Walk(s, func(n syntax.Node) bool {
		if r, ok := n.(*syntax.Redirect); ok && r.Hdoc != nil {
			stop = ";" // a line break would start the heredoc's body
		}
		return true
	})
	var edits []zshEdit
	syntax.Walk(s, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		for i, w := range call.Args {
			lit, text := w.Lit(), stop
			switch {
			case lit == "}" && i == len(call.Args)-1:
				text = " "
			case lit == "{", lit == "}":
			case lit == "do" && i == 2 && call.Args[0].Lit() == "repeat":
			default:
				continue
			}
			edits = append(edits, zshEdit{zshOffset(w.Pos()), zshOffset(w.End()), text})
		}
		return true
	})
	return edits
}

// stmtSource is a statement's own text, without its terminator: its command and
// redirects, and the body of every heredoc in it.
func stmtSource(text string, s *syntax.Stmt) string {
	start, end := zshOffset(s.Pos()), stmtWindowEnd(text, s)
	if start < 0 || end > len(text) || start > end {
		return ""
	}
	return text[start:end]
}

// stmtWindowEnd is where the text a statement needs ends: its own, or the
// delimiter line of the last heredoc in it (`cat <<EOF | sh` ends before the
// body as far as the parser's positions go).
func stmtWindowEnd(text string, s *syntax.Stmt) int {
	end := zshStmtBodyEnd(s)
	syntax.Walk(s, func(n syntax.Node) bool {
		if r, ok := n.(*syntax.Redirect); ok && r.Hdoc != nil {
			if e := zshOffset(r.Hdoc.End()); e > end && e <= len(text) {
				end = e
				if nl := strings.IndexByte(text[e:], '\n'); nl >= 0 {
					end += nl
				} else {
					end = len(text)
				}
			}
		}
		return true
	})
	return end
}
