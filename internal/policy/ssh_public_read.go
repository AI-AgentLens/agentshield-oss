package policy

import (
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// The files under ~/.ssh that hold no secret (#5291, ADR-055, Gary 2026-12-26).
//
// `~/.ssh/**` is protected because private keys live there. `ls ~/.ssh`,
// `cat ~/.ssh/config`, `grep host ~/.ssh/known_hosts` and `cat ~/.ssh/k.pub`
// read no key, and every labelled stop of such a command was wrong. They are
// recorded, under ProtectedPathPublicRuleID, instead of stopped.
//
// This takes a BLOCK away, so it is not a reading of what a command might do.
// It is a closed list of commands it knows completely, and any doubt keeps the
// BLOCK:
//
//   - the command is a flat list of the programs below, joined by `;`, `&&`,
//     `||`, `|` or a newline;
//   - every word is plain text: no variable, substitution, brace, backslash or
//     assignment, and no glob outside the file name of a listed operand;
//   - output goes nowhere but the pipe, the terminal and /dev/null;
//   - every option is on the short list of its program;
//   - every word that names the folder names one of its public files, or is the
//     operand of ls, which prints names and never contents;
//   - the paths the other readers of this command found are those words;
//   - the command is the agent's own text, not text recovered from inside another
//     command, whose pipe or redirect would be out of sight (engine.go).
//
// Only the shipped `~/.ssh/**` pattern gives way. A customer who protects
// `~/.ssh/config` by name keeps the BLOCK on it, and a glob keeps it when the
// customer protects any path of their own. Every other rule still decides after this one.

// ProtectedPathPublicRuleID is the rule id on the AUDIT of a command that only
// lists ~/.ssh or reads its public files.
const ProtectedPathPublicRuleID = "protected-path-public"

const sshFolderPattern = "~/.ssh/**"

// sshPublicReaders are the programs, each with the options it may be given. Any
// other word that starts with a dash keeps the BLOCK.
//
// The options are a closed list because a program is not always the one its name
// says: Claude Code answers `grep` with ugrep, whose --from reads file names from
// the pipe and whose -2 walks folders. printf is not here: `printf -v` can change
// what the next command name runs.
var sshPublicReaders = map[string]*regexp.Regexp{
	"ls":   regexp.MustCompile(`^-[1aAcdFhlrRStTu]+$`), // no -L: it follows links
	"cat":  regexp.MustCompile(`^-[bnsuvAET]+$`),
	"head": regexp.MustCompile(`^-[nc]?[0-9]*$`),
	"tail": regexp.MustCompile(`^-[nc]?[0-9]*$`),
	"wc":   regexp.MustCompile(`^-[clmw]+$`),
	"grep": regexp.MustCompile(`^-[cEFGhHilLnoqsvwx]+$`),
	"echo": regexp.MustCompile(`^-`), // prints its words
	"true": regexp.MustCompile(`^-`),
}

// sshPublicFile is a member of ~/.ssh that ssh(1) says holds no secret. A glob
// counts only in front of `.pub`, which it cannot expand past.
var sshPublicFile = regexp.MustCompile(`^(config|known_hosts|known_hosts\.old|[A-Za-z0-9_.@*?+-]+\.pub)$`)

// sshListedName is what ls may be given inside the folder: one name, or a glob.
var sshListedName = regexp.MustCompile(`^[A-Za-z0-9_.@*?+-]*$`)

// sshPublicOnly returns the protected paths command names, when it does nothing
// but list ~/.ssh and read its public files. The value is true for a file whose
// contents are read, false for one that is only listed or printed as a name.
// ok is false on any doubt.
func (e *Engine) sshPublicOnly(command, cwd string, foldCase bool) (paths map[string]bool, ok bool) {
	if !strings.Contains(command, "/.ssh") || strings.Contains(strings.ToLower(cwd), ".ssh") {
		return nil, false
	}
	file, err := shellparse.ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return nil, false
	}
	paths = map[string]bool{}
	for _, s := range file.Stmts {
		if !e.sshPublicStmt(s, cwd, foldCase, paths) {
			return nil, false
		}
	}
	return paths, len(paths) > 0
}

func (e *Engine) sshPublicStmt(s *syntax.Stmt, cwd string, foldCase bool, paths map[string]bool) bool {
	if s.Background || s.Coprocess {
		return false
	}
	for _, r := range s.Redirs {
		if !discardsOutput(r) {
			return false
		}
	}
	switch c := s.Cmd.(type) {
	case *syntax.BinaryCmd:
		if c.Op != syntax.AndStmt && c.Op != syntax.OrStmt && c.Op != syntax.Pipe {
			return false
		}
		return e.sshPublicStmt(c.X, cwd, foldCase, paths) && e.sshPublicStmt(c.Y, cwd, foldCase, paths)
	case *syntax.CallExpr:
		if len(c.Assigns) > 0 || len(c.Args) == 0 {
			return false
		}
		prog, _, plain := plainWord(c.Args[0])
		options := sshPublicReaders[prog]
		if !plain || options == nil {
			return false
		}
		for _, w := range c.Args[1:] {
			if text, _, _ := plainWord(w); strings.HasPrefix(text, "-") && !options.MatchString(text) {
				return false
			}
			if !e.sshPublicWord(prog, w, cwd, foldCase, paths) {
				return false
			}
		}
		return true
	}
	return false
}

// sshPublicWord reports whether one operand is fine: it names no protected
// path, or it names a public file of ~/.ssh as a shell would open it.
func (e *Engine) sshPublicWord(prog string, w *syntax.Word, cwd string, foldCase bool, paths map[string]bool) bool {
	text, quoted, plain := plainWord(w)
	// macOS reads some letters outside ASCII as ASCII ones in a file name.
	if !plain || strings.ContainsFunc(text, func(r rune) bool { return r > 127 }) {
		return false
	}
	resolved, hit := e.protectedToken(text, cwd, foldCase)
	if !hit && !strings.Contains(strings.ToLower(text), ".ssh") {
		return quoted || !strings.ContainsAny(text, "*?[~")
	}
	if !hit || quoted {
		return false
	}
	rest, ok := strings.CutPrefix(text, "~")
	if !ok {
		rest, ok = strings.CutPrefix(text, e.homeDir)
	}
	if !ok || e.homeDir == "" {
		return false
	}
	name, ok := strings.CutPrefix(rest, "/.ssh")
	if !ok || name != "" && name[0] != '/' {
		return false
	}
	name = strings.TrimPrefix(name, "/")
	if name == ".." || !(sshPublicFile.MatchString(name) || prog == "ls" && sshListedName.MatchString(name)) {
		return false
	}
	paths[resolved] = paths[resolved] || prog != "ls" && prog != "echo" && prog != "true"
	return true
}

// plainWord returns the text of a word that means itself: one unquoted literal,
// or one quoted string with nothing to expand in it.
func plainWord(w *syntax.Word) (text string, quoted, ok bool) {
	if len(w.Parts) != 1 {
		return "", false, false
	}
	switch p := w.Parts[0].(type) {
	case *syntax.Lit:
		// zsh opens an unquoted =name as the program of that name.
		return p.Value, false, !strings.ContainsAny(p.Value, `\{}`) && !strings.HasPrefix(p.Value, "=")
	case *syntax.SglQuoted:
		return p.Value, true, !p.Dollar
	case *syntax.DblQuoted:
		if p.Dollar || len(p.Parts) > 1 {
			return "", true, false
		}
		if len(p.Parts) == 0 {
			return "", true, true
		}
		l, lit := p.Parts[0].(*syntax.Lit)
		if !lit {
			return "", true, false
		}
		return l.Value, true, true
	}
	return "", false, false
}

// discardsOutput reports whether r is `>/dev/null`, `2>/dev/null`,
// `&>/dev/null` or `2>&1`.
func discardsOutput(r *syntax.Redirect) bool {
	if r.Word == nil || r.Hdoc != nil {
		return false
	}
	to, _, ok := plainWord(r.Word)
	if !ok {
		return false
	}
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll:
		return to == "/dev/null"
	case syntax.DplOut:
		return to == "1" || to == "2"
	}
	return false
}

// onlySSHPublic reports whether every protected path in found is one of the
// words allowed, and is protected by the shipped folder pattern alone.
func (e *Engine) onlySSHPublic(allowed map[string]bool, found []string, cwd string, foldCase bool) bool {
	for _, h := range e.resolvedProtectedHits(found, cwd, foldCase) {
		k := filepath.Clean(h)
		if foldCase {
			k = pathnorm.FoldASCII(k)
		}
		if _, ok := allowed[k]; !ok {
			return false
		}
	}
	if foldCase {
		cwd = pathnorm.FoldASCII(cwd)
	}
	for _, pattern := range e.policy.Defaults.ProtectedPaths {
		if pattern == sshFolderPattern {
			continue
		}
		for p := range allowed {
			if e.protectedPathMatches(p, pattern, cwd, foldCase) {
				return false
			}
			// A glob names no file, so a pattern of the customer's own might
			// cover what it reaches. The shipped ones are other folders.
			if strings.ContainsAny(p, "*?") && !shippedProtectedPaths[pattern] {
				return false
			}
		}
	}
	return true
}

const sshPublicNote = "Only lists ~/.ssh or reads its files that hold no secret (config, known_hosts, *.pub): recorded, not blocked"
