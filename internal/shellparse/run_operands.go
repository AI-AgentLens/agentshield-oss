package shellparse

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// This file tells a downloaded file that RUNS from one that is only READ, for
// sf-block-download-execute (#5385, ADR-027). That check stops an interpreter
// with the download among its operands. In `python3 - page.html <<'EOF'` the
// program is the here-document, and in `python3 tools/x.py page.xml` it is
// x.py: the download is an argument.
//
// Both answers are false when unsure, because a true answer takes a BLOCK
// away. Every table is a list of what is known to be harmless and holds only
// what a recorded command needed. Nothing here lists ways to run a file.
//
// Out of reach on purpose, as in pipe_flow.go: what a script file does with the
// data file it is handed.

// downloadNameRe gates the work: no downloader named, nothing to answer.
var downloadNameRe = regexp.MustCompile(`\b(curl|wget|fetch|aria2c)\b`)

// downloadFlow is commandFlow with what is asked of the whole command here.
type downloadFlow struct {
	*commandFlow
	onlyRead bool
}

func newDownloadFlow(pc *ParsedCommand, file *syntax.File, f *commandFlow) *downloadFlow {
	return &downloadFlow{commandFlow: f, onlyRead: downloadsOnlyRead(pc, file, f)}
}

// DownloadsOnlyRead reports whether the command is one flat list of statements
// this file knows, and each file it downloads is the argument of at most one
// of them.
func (pc *ParsedCommand) DownloadsOnlyRead() bool {
	return pc.whole != nil && pc.whole.onlyRead
}

func downloadsOnlyRead(pc *ParsedCommand, file *syntax.File, f *commandFlow) bool {
	if len(pc.Substitutions) > 0 || len(pc.Subcommands) > 0 {
		return false
	}
	for _, s := range file.Stmts {
		if !isFlatStmt(s) {
			return false
		}
	}
	// $'...' spells a file name in a way the name match below does not read.
	if hasDollarQuote(file) {
		return false
	}
	type saved struct {
		by   int
		stem string
	}
	var files []saved
	for i, seg := range pc.Segments {
		if seg.Wrapped {
			return false
		}
		names, ok := []string(nil), true
		switch {
		case seg.Executable == "", seg.Executable == "cd", seg.Executable == "mkdir", pureFilters[seg.Executable]:
		case seg.Executable == "curl":
			names, ok = curlOutputs(seg)
		default:
			ok = runsKnownProgram(seg, f)
		}
		for _, r := range seg.Redirects {
			if !writesFile(r) {
				continue
			}
			if ok = ok && isDataFile(r.Path); seg.Executable == "curl" {
				names = append(names, r.Path)
			}
		}
		if !ok {
			return false
		}
		for _, n := range names {
			if !isDataFile(n) {
				return false
			}
			stem, _, _ := strings.Cut(path.Base(plainText(n)), ".")
			files = append(files, saved{i, stem})
		}
	}
	words := make([]string, len(pc.Segments))
	for i, seg := range pc.Segments {
		words[i] = referenceText(seg)
	}
	for _, s := range files {
		refs := 0
		for _, w := range words[s.by+1:] {
			if strings.Contains(w, s.stem) || strings.Contains(w, unreadable) {
				refs++
			}
		}
		if refs > 1 {
			return false
		}
	}
	return true
}

// shortNameRe holds a shell variable no program here reads from its
// environment. PATH, LD_PRELOAD, PYTHONPATH, BASH_ENV and IFS do not fit it.
var shortNameRe = regexp.MustCompile(`^[A-Za-z]{1,2}$`)

// isFlatStmt reports whether s is calls joined by `|`, `&&` or `||`, or plain
// assignments, run in the order they are written: no loop, group, function,
// background job, and no variable another program could read.
func isFlatStmt(s *syntax.Stmt) bool {
	if s.Background || s.Coprocess {
		return false
	}
	switch c := s.Cmd.(type) {
	case *syntax.BinaryCmd:
		return isFlatStmt(c.X) && isFlatStmt(c.Y)
	case *syntax.CallExpr:
		for _, a := range c.Assigns {
			if a.Name == nil || a.Array != nil || !shortNameRe.MatchString(a.Name.Value) {
				return false
			}
		}
		return true
	}
	return false
}

// unreadable stands for a word whose value the text does not show. It may be
// the name of any file. So may a letter outside ASCII: macOS opens pass.txt
// for `paſs.txt`.
const unreadable = "\x00"

var notASCII = regexp.MustCompile(`[^\x00-\x7f]`)

func plainText(w string) string { return strings.ToLower(quoteChars.Replace(w)) }

// referenceText is every word and redirect target of seg, for asking whether
// it names a file. A bare word count (`wc -c page.html`) is no reference.
func referenceText(seg CommandSegment) string {
	var b strings.Builder
	words := append([]string{}, seg.RawWords...)
	for _, r := range seg.Redirects {
		words = append(words, r.Path)
	}
	for _, w := range words {
		b.WriteString(plainText(w) + "\n")
		if strings.ContainsAny(w, "$`*?[{") || notASCII.MatchString(w) {
			b.WriteString(unreadable)
		}
	}
	if t := b.String(); seg.Executable != "wc" || len(seg.Redirects) > 0 || len(seg.pipes) > 0 || strings.Contains(t, unreadable) {
		return t
	}
	return ""
}

// DownloadsSaveNothing reports whether every download of the command sends its
// output to /dev/null or the terminal, so that no file holds it (a health
// check: `curl -s -o /dev/null -w '%{http_code}' URL`), and no other command
// places files the text does not name.
func (pc *ParsedCommand) DownloadsSaveNothing() bool {
	if pc.whole == nil || pc.whole.rerouted {
		return false
	}
	for _, seg := range AllSegments(pc) {
		if seg.Executable != "" && placesUnnamedFiles(seg) {
			return false
		}
	}
	named := len(downloadNameRe.FindAllString(pc.whole.text, -1))
	for _, seg := range pc.Segments {
		if !IsDownloadCommand(seg.Executable) {
			continue
		}
		saved, ok := curlOutputs(seg)
		if !ok || len(saved) > 0 || seg.writesAnyFile() || len(seg.pipes) > 0 {
			return false
		}
		named--
	}
	return named == 0 // a downloader named anywhere else is not read here
}

// runsKnownProgram reports whether seg is an interpreter whose program is a
// here-document that only reads, or a script file named once per run and
// nowhere else: not saved, written or listed by this command.
func runsKnownProgram(seg CommandSegment, f *commandFlow) bool {
	if seg.readsPipe() {
		return false
	}
	if body, ok := pythonHeredocProgram(seg); ok {
		return pythonOnlyReads(body)
	}
	for _, r := range seg.Redirects {
		if strings.HasPrefix(r.Op, "<") {
			return false
		}
	}
	script, _ := interpreterScript(seg)
	return script != "" && !notASCII.MatchString(script) && !strings.Contains(seg.Executable, "/") &&
		strings.Count(f.text, strings.ToLower(path.Base(script))) == f.scriptRuns[script]
}

var (
	pythonAlone = regexp.MustCompile(`^-[bBdEIOPqsSu]+$`)
	quotedDelim = regexp.MustCompile(`['"\\]`)
)

// pythonHeredocProgram returns the here-document python runs as its program:
// `python3 [options] - args <<'EOF'`. ok needs a delimiter with a quote in it
// (the shell leaves the text alone) and nothing else on standard input. zsh
// joins every input a command has, so a second one is part of the program.
func pythonHeredocProgram(seg CommandSegment) (body string, ok bool) {
	if strings.TrimRight(seg.Executable, "0123456789.") != "python" {
		return "", false
	}
	for _, w := range seg.RawWords {
		w = payloadValue(w)
		if w == "-" {
			break
		}
		if !pythonAlone.MatchString(w) {
			return "", false
		}
	}
	docs := 0
	for _, r := range seg.Redirects {
		switch {
		case strings.HasPrefix(r.Op, "<<") && r.Op != "<<<" && (r.Fd == "" || r.Fd == "0") && quotedDelim.MatchString(r.Path):
			docs++
		case strings.HasPrefix(r.Op, "<"), r.Fd != "" && r.Fd != "1" && r.Fd != "2":
			return "", false
		}
	}
	return seg.InterpHeredocBody, docs == 1
}

// dataFileRe is a file name no interpreter imports and no script is saved
// under. The name must be literal; the folder may be an expansion.
var dataFileRe = regexp.MustCompile(`^[\w+-][\w.+-]*\.(html?|jsonl?|xml|csv|tsv|txt|md|log)$`)

func isDataFile(word string) bool {
	return dataFileRe.MatchString(path.Base(payloadValue(word)))
}

var writeOutNumber = regexp.MustCompile(`%\{(http_code|response_code|size_download|time_total)\}`)

// curlOutputs returns the files curl's -o options name, /dev/null left out. ok
// is false for any option not known to leave files alone.
func curlOutputs(seg CommandSegment) (saved []string, ok bool) {
	if seg.Executable != "curl" {
		return nil, false
	}
	for i := 0; i < len(seg.RawWords); i++ {
		w, next := payloadValue(seg.RawWords[i]), ""
		if i+1 < len(seg.RawWords) {
			next = payloadValue(seg.RawWords[i+1])
		}
		switch {
		case curlOutputOption.MatchString(w):
			i++
			if next != "/dev/null" {
				saved = append(saved, next)
			}
		case w == "-w" || w == "--write-out":
			i++
			if strings.ContainsAny(writeOutNumber.ReplaceAllString(next, ""), "%$`@") {
				return nil, false
			}
		case strings.HasPrefix(w, "$"),
			strings.HasPrefix(w, "-") && !curlPrintOption.MatchString(w) && !curlPrintLong.MatchString(w):
			return nil, false
		}
	}
	return saved, true
}

// hasDollarQuote reports a $'...' word anywhere in the command.
func hasDollarQuote(file *syntax.File) bool {
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if q, ok := n.(*syntax.SglQuoted); ok && q.Dollar {
			found = true
		}
		return !found
	})
	return found
}
