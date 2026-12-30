package analyzer

import (
	"path"
	"slices"
	"strings"
)

// Two more ways to write "download a file, then run it" (#5615, ADR-027
// amendment of 2026-12-27, Gary): the run step may be `source F` or `. F`, and
// the download may be saved by `tee F`. Both only add a finding.

// sourcesFile reports whether any of segs loads file into the running shell.
// Only the first operand is the program: `source ./lib.sh F` hands F to lib.sh
// as an argument. A wrapper is not refused: `command . F` runs F.
func sourcesFile(segs []CommandSegment, file string, name func(CommandSegment) string, r quoteReading) bool {
	for _, s := range segs {
		if p := r.word(name(s)); p != "source" && p != "." {
			continue
		}
		if len(s.Args) > 0 && namesFile(r.word(s.Args[0]), r.word(file)) {
			return true
		}
	}
	return false
}

// namesFile is isExecuteOfFile's comparison: the same word, or a path that
// ends in it.
func namesFile(word, file string) bool {
	return file != "" && (word == file || strings.HasSuffix(word, "/"+file))
}

// downloadTeeTwin is the download-then-run scan for `curl URL | tee F; sh F`.
// tee writes what it reads, so F is the download, but only when nothing stands
// between the two: `curl URL | jq . | tee F` saves what jq printed.
//
// What counts as running F is narrower here than for `-o F` (runsAsProgram).
// Install guides save keys and package lists this way
// (`curl … | sudo tee /etc/apt/…; sudo chmod 644 …`), and
// `curl … | tee d.json; python3 report.py d.json` reads the file.
func downloadTeeTwin(parsed *ParsedCommand, name func(CommandSegment) string, r quoteReading) []Finding {
	for i, dl := range parsed.Segments {
		if !isDownloadCommand(name(dl)) || !downloadStdoutIsBody(dl, name(dl)) {
			continue
		}
		for t := i + 1; t < len(parsed.Segments); t++ {
			tee := parsed.Segments[t]
			if name(tee) != "tee" || !dl.PipesInto(tee) {
				continue
			}
			for _, run := range parsed.Segments[t+1:] {
				reach := carrierReach(run, maxCarrierDepth)
				for _, arg := range tee.Args {
					if file := r.word(arg); runsAsProgram(reach, file, name, r) {
						return []Finding{downloadExecuteFinding(dl, run, file)}
					}
				}
			}
		}
	}
	return nil
}

// runsAsProgram reports whether any of segs runs file itself: by its own name,
// as the first operand of an interpreter, from inline Python that opens and
// runs it, or by loading it. A chmod is not a run, and neither is an
// interpreter that gets the file as a later argument.
func runsAsProgram(segs []CommandSegment, file string, name func(CommandSegment) string, r quoteReading) bool {
	for _, s := range segs {
		if namesFile(r.word(s.Executable), file) {
			return true
		}
		if isShellOrInterpreter(r.word(name(s))) && !hasInlineCodeFlag(s) && !isSafeModuleInvocation(s) &&
			len(s.Args) > 0 && namesFile(r.word(s.Args[0]), file) {
			return true
		}
	}
	return sourcesFile(segs, file, name, r) ||
		file != "" && slices.Contains(inlinePythonRuns(segs, name, r), path.Clean(file))
}
