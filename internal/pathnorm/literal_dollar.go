package pathnorm

import (
	"runtime"
	"strings"
)

// Placeholders that stand for a literal `$` and a literal backquote while
// main's reading runs (stripShellQuotesLiteral). Two private-use code points:
// no shell gives them a meaning, and a word that already holds either is not
// read.
const (
	literalDollarMark    = ""
	literalBackquoteMark = ""
)

// StripShellQuotesLiteral is the second reading of a word that
// StripShellQuotes returns as written (#5093).
//
// StripShellQuotes gives up on any word that still holds a `$` or a backquote
// once $'...' and $"..." are decoded, and returns it with its quotes. That is
// right for a live expansion (`"$HOME"/x`, `$(…)`), whose value is not known
// here. But bash and zsh read a `$` or backquote literally inside single
// quotes and inside $'...', and as `\$` or "\`" unquoted or inside double
// quotes. Such a word is static, and because its quotes survived, the path it
// names never reached protected_paths: `cat '<home>/Q1$x/../.kube/config'`
// decided ALLOW where `cat <home>/.kube/config` BLOCKs.
//
// This reading decides liveness by quote context. When every `$` and
// backquote in s is literal and at least one is present, it returns the word
// as StripShellQuotes reads a word with no `$`: the POSIX deletion off
// Windows, bash's own quote removal on Windows (#5049). It does so by running
// that same reading with each literal character swapped for a placeholder, so
// the two readings cannot drift apart. ok is false, and the caller keeps
// StripShellQuotes's reading, when:
//   - a `$` or backquote is live (unquoted, or unescaped inside double quotes,
//     even where a shell would read it literally, such as a trailing `$`), or
//     none is present at all;
//   - a quote is left open, or the word already holds a placeholder;
//   - a $'...' escape decodes to `$`, a backquote or a placeholder, which this
//     reading does not model;
//   - the value holds `$'` or `$"`, so StripShellQuotes would decode it again
//     where the shell does not. Every value returned here holds a `$` or a
//     backquote and neither pair, so StripShellQuotes returns it unchanged:
//     a caller may pass it on to code that strips quotes again.
//
// It is a READING, not a replacement: StripShellQuotes is unchanged for every
// caller. Callers whose match only adds a finding (normalize's path
// extraction, through LiteralDollarPaths) read it as well; the rest never see
// it.
func StripShellQuotesLiteral(s string) (string, bool) {
	return stripShellQuotesLiteral(s, runtime.GOOS)
}

// StripShellQuotesLiteralFor is StripShellQuotesLiteral as goos runs it, so a
// caller's tests can take the Windows reading on any OS.
func StripShellQuotesLiteralFor(s, goos string) (string, bool) {
	return stripShellQuotesLiteral(s, goos)
}

func stripShellQuotesLiteral(s, goos string) (string, bool) {
	marked, dollars, backquotes, ok := markLiteralExpansions(s)
	if !ok {
		return "", false
	}
	out := stripShellQuotes(marked, goos)
	// A $ or backquote left here came out of a $'...' or $"..." span, or the
	// reading gave up and returned marked as written: either way, not static.
	// A placeholder count that moved means a decoded escape wrote one.
	if strings.ContainsAny(out, "$`") ||
		strings.Count(out, literalDollarMark) != dollars ||
		strings.Count(out, literalBackquoteMark) != backquotes {
		return "", false
	}
	out = strings.NewReplacer(literalDollarMark, "$", literalBackquoteMark, "`").Replace(out)
	if strings.Contains(out, "$'") || strings.Contains(out, `$"`) {
		return "", false
	}
	return out, true
}

// markLiteralExpansions swaps each `$` and backquote that the shell reads
// literally for its placeholder and reports how many of each it swapped. ok
// is false when any `$` or backquote is live, when nothing was swapped, when
// a quote is left open, or when s already holds a placeholder.
//
// The quote states, as bash and zsh read them (verified with printf on bash
// 3.2.57, bash 5.3 and zsh 5.9):
//
//	unquoted  \x escapes any x; `\$` and "\`" are literal. '...' opens
//	          single quotes, "..." double quotes, $'...' ANSI-C quoting and
//	          $"..." locale quoting (read as double quotes). Any other `$` and
//	          any backquote is live.
//	'...'     everything is literal up to the next quote.
//	"..."     \ escapes the next byte; `\$` and "\`" are literal. An
//	          unescaped `$` or backquote is live.
//	$'...'    \ escapes the next byte; a `$` or backquote is literal.
//
// An escaped `\$` loses its backslash here, because the shell removes it in
// both places it can appear: the POSIX reading would delete it anyway, and
// bash's quote removal on Windows keeps a backslash before `$` inside double
// quotes only because it assumes `$` never reaches it.
func markLiteralExpansions(s string) (marked string, dollars, backquotes int, ok bool) {
	if !strings.ContainsAny(s, "$`") || strings.Contains(s, literalDollarMark) || strings.Contains(s, literalBackquoteMark) {
		return "", 0, 0, false
	}
	const (
		unquoted = iota
		single
		double
		ansiC
	)
	var b strings.Builder
	b.Grow(len(s) + 8)
	mark := func(c byte) {
		if c == '$' {
			b.WriteString(literalDollarMark)
			dollars++
			return
		}
		b.WriteString(literalBackquoteMark)
		backquotes++
	}
	isExpansion := func(c byte) bool { return c == '$' || c == '`' }
	state := unquoted
	n := len(s)
	for i := 0; i < n; i++ {
		c := s[i]
		switch state {
		case unquoted:
			switch {
			case c == '\\':
				if i+1 < n && isExpansion(s[i+1]) {
					mark(s[i+1])
					i++
					continue
				}
				b.WriteByte(c)
				if i+1 < n {
					i++
					b.WriteByte(s[i])
				}
				continue
			case c == '\'':
				state = single
			case c == '"':
				state = double
			case c == '$' && i+1 < n && s[i+1] == '\'':
				b.WriteString("$'")
				i++
				state = ansiC
				continue
			case c == '$' && i+1 < n && s[i+1] == '"':
				b.WriteString(`$"`)
				i++
				state = double
				continue
			case isExpansion(c):
				return "", 0, 0, false
			}
			b.WriteByte(c)
		case single:
			if c == '\'' {
				state = unquoted
			} else if isExpansion(c) {
				mark(c)
				continue
			}
			b.WriteByte(c)
		case double:
			switch {
			case c == '\\':
				if i+1 < n && isExpansion(s[i+1]) {
					mark(s[i+1])
					i++
					continue
				}
				b.WriteByte(c)
				if i+1 < n {
					i++
					b.WriteByte(s[i])
				}
				continue
			case c == '"':
				state = unquoted
			case isExpansion(c):
				return "", 0, 0, false
			}
			b.WriteByte(c)
		case ansiC:
			switch {
			case c == '\\':
				b.WriteByte(c)
				if i+1 < n {
					i++
					b.WriteByte(s[i])
				}
				continue
			case c == '\'':
				state = unquoted
			case isExpansion(c):
				mark(c)
				continue
			}
			b.WriteByte(c)
		}
	}
	if state != unquoted || dollars+backquotes == 0 {
		return "", 0, 0, false
	}
	return b.String(), dollars, backquotes, true
}
