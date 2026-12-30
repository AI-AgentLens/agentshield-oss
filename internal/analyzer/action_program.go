package analyzer

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// How an `action:` rule reads the program a command names (ADR-033, "The
// program's name").
//
// # Any path
//
// shellparse.ProgramView leaves a relative path alone: a project script may
// share a system tool's name (#3991). An `action:` rule reads `./gh` as gh all
// the same. It never allows and never negates, and it is asked about these
// views besides the command as written, so a view can only add a finding.
// Nothing else may read them.
//
// # The receipt keeps the other rules
//
// The engine evaluates a command as written and then in further readings, and
// it takes a further reading only when that one is stricter. The other rules
// know some spellings of a program only in a further reading. An `action:`
// rule that BLOCKs before that reading makes the two equal, and the receipt
// loses every rule the further reading would have named.
//
// So an action rule does not decide on a name that a further reading resolves
// before that reading had its turn. There are two such spellings:
//
//   - a full path (`/usr/bin/gh`, `~/bin/gh`): the reading that sets
//     ResolveProgramPaths. The views below leave it alone, and the caller
//     passes ProgramView's result where there is one;
//   - a path with an expansion in it (`$HOME/bin/gh`, `$D/gh`, `~+/gh`): the
//     dry run.
//
// A match on the second waits (Finding.waits): it is left out of an
// evaluation whose decision it would raise (settleWaiting), and fires in the
// reading that resolves the name, beside the other rules. A name no reading
// resolves (`sudo $HOME/bin/gh`) is not read, as `structural:` does not read
// it (ADR-033, "Limits").
//
// A quoted name (`sudo "gh" pr merge`) does not wait: `structural:` decides it
// at once, and a wait that depends on what else the command holds can last for
// good (TestActionRule_NeverBehindStructural).

// actionView is one reading of a command that action rules are asked about.
type actionView struct {
	parsed  *ParsedCommand
	twoWays bool // readsTwoWays(parsed)
	runtime bool // it reads a name with an expansion in its path
}

// actionViews are the views of parsed, in the order they are asked. pv is
// the program-name view (AnalysisContext.restrictView), or nil.
func actionViews(parsed, pv *ParsedCommand, tw, twv bool) []actionView {
	views := []actionView{{parsed: parsed, twoWays: tw}}
	base := parsed
	if pv != nil {
		base, tw = pv, twv
		views = append(views, actionView{parsed: pv, twoWays: twv})
	}
	if bare := actionProgramView(base, false); bare != nil {
		base = bare
		views = append(views, actionView{parsed: bare, twoWays: tw})
	}
	if named := actionProgramView(base, true); named != nil {
		views = append(views, actionView{parsed: named, twoWays: tw, runtime: true})
	}
	return views
}

// actionProgramView returns parsed with every program that is spelled as a
// relative path, or with a `.exe` ending, under its bare name, or nil when
// there is none. With runtime it reads the programs whose path holds an
// expansion instead.
func actionProgramView(parsed *ParsedCommand, runtime bool) *ParsedCommand {
	if parsed == nil {
		return nil
	}
	changed := false
	out := *parsed
	out.Segments = make([]CommandSegment, len(parsed.Segments))
	for i, seg := range parsed.Segments {
		full := seg.Program != "" && seg.Program != seg.Executable
		if name := programBaseName(seg.Executable, runtime); name != seg.Executable && !full {
			changed = true
			seg.Executable = name
			// The parser takes a subcommand out of the arguments only for a
			// program it knows by name (as in shellparse.ProgramView).
			if seg.SubCommand == "" && len(seg.Args) > 0 && shellparse.IsSubcommandTool(name) {
				seg.SubCommand = shellparse.NormalizeExecName(seg.Args[0])
				seg.Args = seg.Args[1:]
			}
		}
		out.Segments[i] = seg
	}
	out.Subcommands = make([]*ParsedCommand, 0, len(parsed.Subcommands))
	for _, sub := range parsed.Subcommands {
		if view := actionProgramView(sub, runtime); view != nil {
			changed = true
			sub = view
		}
		out.Subcommands = append(out.Subcommands, sub)
	}
	if !changed {
		return nil
	}
	return &out
}

// programBaseName is the bare name of the program exe runs, whatever path it
// is spelled with. A path with an expansion in it is read only with runtime,
// and a name known only at run time (`$D/$T`) stays as written.
func programBaseName(exe string, runtime bool) string {
	word := dropQuotes(exe) // the parser leaves them on a word that holds a `$`
	// `~+/x` is the shell's spelling of `$PWD/x`.
	if (strings.ContainsAny(exe, "$`") || strings.HasPrefix(word, "~+/")) != runtime {
		return exe
	}
	// A native Windows path, which a quoted word keeps (`"C:\bin\x.exe"`,
	// `"\\host\share\x.exe"`): its separators are backslashes. Only these two
	// openings, because elsewhere a backslash is an escape.
	if nativeWindowsPath.MatchString(word) {
		word = strings.ReplaceAll(word, `\`, "/")
	}
	base := path.Base(word)
	if strings.HasSuffix(word, "/") || base == "." || base == ".." || strings.ContainsAny(base, "$`") {
		return exe
	}
	return strings.TrimSuffix(base, ".exe")
}

var nativeWindowsPath = regexp.MustCompile(`^(?:[A-Za-z]:\\|\\\\)`)

// settleWaiting decides about the findings that wait for a further reading.
// They stay when the other findings already decide as strictly: the evaluation
// then decides what it decides without them, and its record names them too.
// Otherwise they are left out.
func settleWaiting(c *Combiner, findings []Finding, defaultDecision string) []Finding {
	waits := func(f Finding) bool { return f.waits }
	if !slices.ContainsFunc(findings, waits) {
		return findings
	}
	without := slices.DeleteFunc(slices.Clone(findings), waits)
	if c.Combine(findings, defaultDecision).Decision == c.Combine(without, defaultDecision).Decision {
		return findings
	}
	return without
}
