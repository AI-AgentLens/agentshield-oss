package shellparse

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// This file answers the two questions a "producer piped into an interpreter"
// rule needs beyond the program names (#5494, #5384, #4549):
//
//   - RunsStdin: is the interpreter's program its standard input?
//     `curl U | bash` runs the download; `curl U | python3 tools/x.py` runs
//     x.py and hands it the download as data.
//   - PipeFeeds: can one command's output reach another's standard input?
//     Segments is a flat list, so `go test | tail -1; ls | bash` read as `go`
//     being piped and `bash` being piped into.
//
// Both answer TRUE when unsure, because a false answer takes a BLOCK away.
// Every table here is therefore the set of things known to be harmless, and a
// word, option or command outside it keeps the finding.
//
// Out of reach on purpose: what a script does with the input it is handed. A
// script that runs its own stdin, or saves it for a later statement, is a
// program this text does not show.

// pipePos is a segment's place in one pipeline: stage of the chain-th
// pipeline of the command. A group is one stage, and every segment in it
// carries that stage besides the places it has inside the group.
type pipePos struct {
	chain uint
	stage int
}

// commandFlow is what the two questions need from the whole command.
type commandFlow struct {
	// text is the command as parsed, quotes and backslashes removed and
	// lower-cased, for asking whether a file is named anywhere else in it.
	text string
	// rerouted: a function, a coprocess, a redirect to a file on a group or on
	// `exec`, or one of the rerouters carries output somewhere its own
	// pipeline does not show.
	rerouted bool
	// startupCode: a variable that makes an interpreter run or read more than
	// its script file (BASH_ENV, PYTHONINSPECT, ...) is named.
	startupCode bool
	// scriptRuns counts the top-level runs of each script file, and
	// hiddenWrite says a command here writes files whose names the text does
	// not show. Read once per command, so many sinks stay linear.
	scriptRuns  map[string]int
	hiddenWrite bool
	// pipedScripts are the scripts that read a pipe. Such a script may save
	// what it reads, so it makes every other script of the command suspect.
	pipedScripts map[string]bool
}

// startupCodeRe names the variables that give an interpreter another program
// source beside the script on its command line. PS4 is expanded, command
// substitutions included, by `bash -x`.
var startupCodeRe = regexp.MustCompile(`bash_env|pythoninspect|node_options|perl5opt|perl5db|rubyopt|ps4=`)

var quoteChars = strings.NewReplacer("\\\n", "", `\`, "", `'`, "", `"`, "")

// newCommandFlow reads file, whose segments and subcommands pc already holds.
func newCommandFlow(pc *ParsedCommand, file *syntax.File, command string) *commandFlow {
	f := &commandFlow{text: strings.ToLower(quoteChars.Replace(command))}
	f.startupCode = startupCodeRe.MatchString(f.text)
	syntax.Walk(file, func(n syntax.Node) bool {
		switch v := n.(type) {
		case *syntax.FuncDecl, *syntax.CoprocClause:
			f.rerouted = true
		case *syntax.Stmt:
			if len(v.Redirs) == 0 {
				break
			}
			if call, ok := v.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 && !callsExec(call) {
				break // the segment carries its own redirects
			}
			for _, r := range v.Redirs {
				if r.Word != nil && writesFile(Redirect{Op: redirectOpString(r), Path: WordToString(r.Word)}) {
					f.rerouted = true
				}
			}
		}
		return !f.rerouted
	})
	for _, seg := range pc.Segments {
		f.rerouted = f.rerouted || rerouters[path.Base(seg.Executable)]
		if script, _ := interpreterScript(seg); script != "" {
			if f.scriptRuns == nil {
				f.scriptRuns, f.pipedScripts = map[string]int{}, map[string]bool{}
			}
			f.scriptRuns[script]++
			if seg.readsPipe() {
				f.pipedScripts[script] = true
			}
		}
	}
	f.hiddenWrite = f.scriptRuns != nil && writesUnnamedFile(pc)
	return f
}

// callsExec reports whether call may be the exec builtin, whose redirects stay
// in force for the statements after it (`exec > f`, `command exec > f`).
func callsExec(call *syntax.CallExpr) bool {
	for _, w := range call.Args {
		if payloadValue(WordToString(w)) == "exec" {
			return true
		}
	}
	return false
}

// writesFile reports whether r sends output to a file, as opposed to
// /dev/null, the terminal or another descriptor.
func writesFile(r Redirect) bool {
	if strings.HasPrefix(r.Op, "<") && r.Op != "<>" {
		return false
	}
	p := payloadValue(r.Path)
	switch p {
	case "/dev/null", "/dev/stdout", "/dev/stderr":
		return false
	}
	return !(strings.HasSuffix(r.Op, "&") && isFdOperand(p))
}

// Recovered returns pc for a text recovered from inside another command (a
// `bash -c` body), which does not show what that command wrote or redirected:
// PipeFeeds and RunsStdin answer true for all of it, DownloadsOnlyRead
// and DownloadsSaveNothing false. pc is not changed.
func (pc *ParsedCommand) Recovered() *ParsedCommand {
	if pc == nil {
		return nil
	}
	out := *pc
	out.flow, out.whole = nil, nil
	out.Subcommands = make([]*ParsedCommand, len(pc.Subcommands))
	for i, sub := range pc.Subcommands {
		out.Subcommands[i] = sub.Recovered()
	}
	return &out
}

// PipeFeeds reports whether the output of segment from can reach the standard
// input of one of the segments in sinks: from is upstream of it in one
// pipeline, or from's output may have been kept somewhere (a file, a variable,
// the clipboard) that another pipeline of the command reads back. sinks is in
// ascending order.
//
// A pipeline's segments are contiguous, so both walks below stop at the first
// segment that shares none with from: a long command of short pipelines costs
// one step per segment, not one per pair.
func (pc *ParsedCommand) PipeFeeds(from int, sinks []int) bool {
	if len(sinks) == 0 {
		return false
	}
	if pc.flow == nil {
		return true // text the parser could not read, or a hand-built command
	}
	src := pc.Segments[from]
	for _, to := range sinks[sort.SearchInts(sinks, from+1):] {
		upstream, shared := src.upstreamOf(pc.Segments[to])
		if upstream {
			return true
		}
		if !shared {
			break
		}
	}
	return !pc.outputEnds(from)
}

func (seg CommandSegment) readsPipe() bool {
	for _, p := range seg.pipes {
		if p.stage > 0 {
			return true
		}
	}
	return false
}

// PipesInto reports whether next is the stage right after seg in one pipeline
// (`seg | next`), so that next reads exactly what seg writes. A stage between
// them may change the text, and is not looked through.
func (seg CommandSegment) PipesInto(next CommandSegment) bool {
	for _, a := range seg.pipes {
		for _, b := range next.pipes {
			if a.chain == b.chain && b.stage == a.stage+1 {
				return true
			}
		}
	}
	return false
}

// HasOwnInput reports whether seg takes its standard input from a redirect of
// its own (`<`, `<<`, `<<<`).
func (seg CommandSegment) HasOwnInput() bool {
	for _, r := range seg.Redirects {
		if strings.HasPrefix(r.Op, "<") && (r.Fd == "" || r.Fd == "0") {
			return true
		}
	}
	return false
}

// PrintsDownload reports whether seg sends a download to its standard output
// and nowhere else.
func (seg CommandSegment) PrintsDownload() bool {
	return IsDownloadCommand(seg.Executable) && !seg.writesAnyFile() && downloadOnlyPrints(seg)
}

// upstreamOf reports whether seg is an earlier stage than other in some
// pipeline, and whether they share a pipeline at all.
func (seg CommandSegment) upstreamOf(other CommandSegment) (upstream, shared bool) {
	for _, a := range seg.pipes {
		for _, b := range other.pipes {
			if a.chain == b.chain {
				if a.stage < b.stage {
					return true, true
				}
				shared = true
			}
		}
	}
	return false, shared
}

// outputEnds reports whether the output of segment from provably goes no
// further than its own pipeline: from only prints, everything after it only
// filters, and nothing on the way writes a file.
func (pc *ParsedCommand) outputEnds(from int) bool {
	src := pc.Segments[from]
	if pc.flow.rerouted || len(src.pipes) == 0 || src.writesAnyFile() {
		return false
	}
	if IsDownloadCommand(src.Executable) && !downloadOnlyPrints(src) {
		return false
	}
	for _, seg := range pc.Segments[from+1:] {
		upstream, shared := src.upstreamOf(seg)
		if upstream && (!isPureFilter(seg) || seg.writesAnyFile()) {
			return false
		}
		if !shared {
			break
		}
	}
	return true
}

func (seg CommandSegment) writesAnyFile() bool {
	for _, r := range seg.Redirects {
		if writesFile(r) {
			return true
		}
	}
	return false
}

// rerouters carry output past its own pipeline without a redirect: tmux and
// screen read the terminal back, and an alias can put a writer behind a
// filter's name.
var rerouters = map[string]bool{"tmux": true, "screen": true, "alias": true}

// pureFilters read stdin or files and write only stdout, whatever their
// options. sed, awk, tee and uniq can write a file and are not here; sort can
// too, and isPureFilter reads its options.
var pureFilters = map[string]bool{
	"head": true, "tail": true, "grep": true, "egrep": true, "fgrep": true,
	"wc": true, "cut": true, "tr": true, "cat": true, "nl": true, "rev": true,
	"tac": true, "jq": true,
}

func isPureFilter(seg CommandSegment) bool {
	if seg.Executable != "sort" {
		return pureFilters[seg.Executable]
	}
	for _, w := range seg.RawWords {
		w = payloadValue(w)
		if !isLiteralWord(w) || (strings.HasPrefix(w, "-") && (strings.HasPrefix(w, "--") || strings.Contains(w, "o"))) {
			return false
		}
	}
	return true
}

var (
	curlPrintOption  = regexp.MustCompile(`^-[sSLfkgivGIN46]*([sSLfkgivGIN46]|[HXAmdu].*)$`)
	curlOutputOption = regexp.MustCompile(`^(-[sSLfkgivGIN46]*o|--output)$`)
	curlPrintLong    = regexp.MustCompile(`^--(silent|show-error|location|fail|insecure|compressed|header|request|user-agent|max-time|connect-timeout|retry|data|data-urlencode|get|url)(=.*)?$`)
	wgetPrintsOption = regexp.MustCompile(`^-[qnv]*O-$`)
)

// downloadOnlyPrints reports whether a downloader sends the download to its
// stdout and nowhere else.
func downloadOnlyPrints(seg CommandSegment) bool {
	words := make([]string, len(seg.RawWords))
	for i, w := range seg.RawWords {
		words[i] = payloadValue(w)
	}
	switch seg.Executable {
	case "curl":
		for i, w := range words {
			if i+1 < len(words) && words[i+1] == "/dev/null" && curlOutputOption.MatchString(w) {
				continue
			}
			if strings.HasPrefix(w, "$") ||
				(strings.HasPrefix(w, "-") && !curlPrintOption.MatchString(w) && !curlPrintLong.MatchString(w)) {
				return false
			}
		}
		return true
	case "wget":
		for i, w := range words {
			if wgetPrintsOption.MatchString(w) ||
				(i+1 < len(words) && words[i+1] == "-" && wgetPrintsOption.MatchString(w+"-")) {
				return true
			}
		}
	}
	return false
}

// RunsStdin reports whether the interpreter at segment i takes its program
// from standard input. It is false only when the command line names a script
// file (or a module that only reads data) and nothing else in the command
// could have written that file or added another program source.
func (pc *ParsedCommand) RunsStdin(i int) bool {
	if pc.flow == nil || pc.flow.startupCode {
		return true
	}
	script, dataOnly := interpreterScript(pc.Segments[i])
	if dataOnly {
		return false
	}
	return script == "" || pc.flow.mayWrite(script)
}

// interpreterScript returns the script file an interpreter's command line
// names, or dataOnly when it names a module that only reads data. Both are
// zero when the program is stdin or when any word before the script is not
// known to leave the next one alone.
func interpreterScript(seg CommandSegment) (script string, dataOnly bool) {
	opts, ok := interpreterOptions[strings.TrimRight(path.Base(seg.Executable), "0123456789.")]
	if !ok {
		return "", false
	}
	for i := 0; i < len(seg.RawWords); i++ {
		w := payloadValue(seg.RawWords[i])
		if !isLiteralWord(w) {
			return "", false
		}
		next := ""
		if i+1 < len(seg.RawWords) {
			next = payloadValue(seg.RawWords[i+1])
		}
		switch {
		case w == "--":
			return scriptPath(next), false
		case opts.module && isJSONToolModule(w, next):
			return "", true
		case opts.takesValue != nil && opts.takesValue.MatchString(w):
			if !isPlainOptionValue(next) {
				return "", false
			}
			i++
		case strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+"):
			if opts.alone == nil || !opts.alone.MatchString(w) {
				return "", false // `-`, `-s`, `-i`, or an option not listed
			}
		default:
			return scriptPath(w), false
		}
	}
	return "", false
}

// interpreterOption holds the options an interpreter can take before its
// script file without changing where the program comes from. Everything else
// (`-s`, `-i`, `-c`, `-r`, `--rcfile`, `--inspect`, ...) is absent on purpose.
type interpreterOption struct {
	alone      *regexp.Regexp // stands alone, or carries its value attached
	takesValue *regexp.Regexp // the next word is its value
	module     bool           // python's -m
}

var (
	shellOptions = interpreterOption{
		alone:      regexp.MustCompile(`^([-+][aefhluvx]+|--(norc|noprofile|posix|login))$`),
		takesValue: regexp.MustCompile(`^[-+][aefhluvx]*o$`),
	}
	pythonOptions = interpreterOption{
		alone:      regexp.MustCompile(`^(-[bBdEIOPqsSu]+|-[bBdEIOPqsSu]*[WX][a-z_0-9:=]+)$`),
		takesValue: regexp.MustCompile(`^-[bBdEIOPqsSu]*[WX]$`),
		module:     true,
	}
	interpreterOptions = map[string]interpreterOption{
		"sh": shellOptions, "bash": shellOptions, "zsh": shellOptions, "dash": shellOptions, "ksh": shellOptions,
		"fish":   {},
		"python": pythonOptions,
		"node":   {alone: regexp.MustCompile(`^--(no-warnings|trace-warnings|no-deprecation|enable-source-maps|experimental-strip-types)$`)},
		"ruby":   {alone: regexp.MustCompile(`^-w$`)},
		"perl":   {alone: regexp.MustCompile(`^-[wWtT]+$`)},
	}
	// optionValue is a `-o`, -W or -X value that names no file and no
	// read-from-stdin mode (`-o stdin`, `-o shinstdin`, `-o interactive`).
	optionValue  = regexp.MustCompile(`^[a-z_0-9:=]+$`)
	stdinSetting = regexp.MustCompile(`stdin|interactive`)
	jsonToolFlag = regexp.MustCompile(`^-[bBdEIOPqsSu]*m$`)
)

func isPlainOptionValue(w string) bool {
	return optionValue.MatchString(w) && !stdinSetting.MatchString(w)
}

func isJSONToolModule(w, next string) bool {
	return jsonToolFlag.MatchString(w) && (next == "json.tool" || next == "json")
}

// isLiteralWord reports whether a dequoted word is the text the program gets:
// no expansion, substitution or glob left in it.
func isLiteralWord(w string) bool {
	return w != "" && !strings.ContainsAny(w, "$`*?[]{}()<>\\'\"")
}

// scriptPath returns w when it reads as an ordinary script file, else "". A
// name with neither a slash nor a dot (node's `inspect`), a name a descriptor
// has under /dev (`cd /dev/fd; bash ./0`) and anything under /dev or /proc is not one.
func scriptPath(w string) string {
	if !isLiteralWord(w) || !strings.ContainsAny(w, "./") {
		return ""
	}
	p := path.Clean(w)
	switch base := path.Base(p); {
	case strings.HasPrefix(p, "/dev/"), strings.HasPrefix(p, "/proc/"),
		strings.Contains(p, "/fd/"),
		base == "." || base == ".." || base == "stdin" || base == "/",
		strings.Trim(base, "0123456789") == "", // a descriptor, after a cd
		strings.HasPrefix(w, "="):              // zsh's =name
		return ""
	}
	return p
}

// unnamedWriters place files whose names their command line need not show.
var unnamedWriters = map[string]bool{
	"tar": true, "bsdtar": true, "gtar": true, "unzip": true, "gunzip": true, "gzip": true,
	"cpio": true, "7z": true, "pax": true, "ditto": true, "patch": true, "git": true,
	"cp": true, "mv": true, "ln": true, "install": true, "rsync": true, "scp": true, "sftp": true,
	"dd": true, "sponge": true, "split": true, "csplit": true, "eval": true, "source": true, ".": true,
	"mount": true, "xargs": true,
}

// gitReadOnly are the git subcommands that leave the working tree alone.
var gitReadOnly = map[string]bool{
	"status": true, "diff": true, "log": true, "show": true, "add": true, "commit": true,
	"push": true, "rev-parse": true, "ls-files": true, "branch": true,
}

// placesUnnamedFiles reports whether seg runs one of unnamedWriters, a git
// subcommand that is not gitReadOnly, or a gh download or clone.
func placesUnnamedFiles(seg CommandSegment) bool {
	switch exe := path.Base(seg.Executable); exe {
	case "git":
		return !gitReadOnly[seg.SubCommand]
	case "gh":
		for _, w := range seg.RawWords {
			if w = payloadValue(w); w == "download" || w == "clone" || strings.HasPrefix(w, "$") {
				return true
			}
		}
		return false
	default:
		return unnamedWriters[exe]
	}
}

var inlineWrite = regexp.MustCompile(`open|write|exec|system|process|spawn|shutil`)

// mayWrite reports whether something in the command could have written script
// before it runs: the file is named anywhere besides the runs of it, another
// script reads a pipe, or a command writes files whose names the text does not
// show.
func (f *commandFlow) mayWrite(script string) bool {
	return f.hiddenWrite ||
		len(f.pipedScripts) > 1 || (len(f.pipedScripts) == 1 && !f.pipedScripts[script]) ||
		strings.Count(f.text, strings.ToLower(path.Base(script))) > f.scriptRuns[script]
}

// writesUnnamedFile reports whether some command in pc writes a file whose
// name its text does not show: an archive tool, a download that saves under
// the server's name, a redirect to an expansion.
func writesUnnamedFile(pc *ParsedCommand) bool {
	for _, seg := range AllSegments(pc) {
		for _, r := range seg.Redirects {
			if writesFile(r) && !isLiteralWord(payloadValue(r.Path)) {
				return true
			}
		}
		switch exe := path.Base(seg.Executable); {
		case placesUnnamedFiles(seg):
			return true
		case IsDownloadCommand(exe) && !downloadOnlyPrints(seg):
			return true
		case strings.Contains(seg.Executable, "/") && seg.readsPipe() && !pureFilters[exe] && !IsShellOrInterpreter(exe):
			return true // a local program handed a pipe may save it
		case exe == "tee":
			for _, w := range seg.RawWords {
				if !isLiteralWord(payloadValue(w)) {
					return true
				}
			}
		case IsShellOrInterpreter(exe):
			// `python3 -c "open(...).write(...)"` with a name built in code.
			for _, w := range seg.RawWords {
				if strings.ContainsAny(w, " \n(") && inlineWrite.MatchString(strings.ToLower(w)) {
					return true
				}
			}
		}
	}
	// A group's own redirect belongs to no segment.
	for _, r := range pc.Redirects {
		if writesFile(r) && !isLiteralWord(payloadValue(r.Path)) {
			return true
		}
	}
	return false
}
