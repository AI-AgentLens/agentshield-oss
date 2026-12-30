package analyzer

import (
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// StatefulAnalyzer detects multi-step attack chains within a single compound
// command connected by &&, ||, ;, or | — e.g. download→execute sequences like
// "curl -o x.sh && bash x.sh" that no single-segment analyzer can detect.
type StatefulAnalyzer struct {
	userRules []StatefulRule // user-defined YAML stateful rules
}

// NewStatefulAnalyzer creates a stateful analyzer.
func NewStatefulAnalyzer() *StatefulAnalyzer {
	return &StatefulAnalyzer{}
}

// SetUserRules attaches user-defined stateful rules from YAML packs.
func (s *StatefulAnalyzer) SetUserRules(rules []StatefulRule) {
	s.userRules = rules
}

func (s *StatefulAnalyzer) Name() string { return "stateful" }

// Analyze checks for multi-step attack patterns.
//
// Runs every check against ctx.Parsed AND, independently, against each
// subcommand reachable from it (shellparse.AllParsedCommands) — a chain like
// "curl x | bash" can sit entirely inside a single command substitution
// ("export y=$(curl x | bash)"), self-contained in its own Subcommand entry
// with its own Operators. Checking only ctx.Parsed's top-level
// Segments/Operators would never see that chain (#3076).
func (s *StatefulAnalyzer) Analyze(ctx *AnalysisContext) []Finding {
	var findings []Finding

	if ctx.Parsed == nil {
		return findings
	}

	// Whether Git Bash's reading of a word can differ (#5049), once per
	// command: it gates every second evaluation below.
	tw := readsTwoWays(ctx.Parsed)
	for _, pc := range shellparse.AllParsedCommands(ctx.Parsed) {
		abandon.Checkpoint() // #4785: parks an evaluation already answered
		// 1. Run built-in Go checks
		// Check compound commands within this single evaluation
		// (e.g., "curl -o x.sh && bash x.sh")
		findings = append(findings, s.checkCompoundDownloadExecute(pc, writtenName, readMain)...)

		// Check for the agentic-pentest decoy-payload pattern: a recon/exploit
		// tool run against a target, followed by fetching an executable
		// artifact FROM THAT SAME HOST, followed by running it (#3654).
		findings = append(findings, s.checkPentestDecoyPayloadExecution(pc, writtenName, readMain)...)

		// 2. Run user-defined YAML stateful rules
		for _, rule := range s.userRules {
			if matchStatefulRuleGated(pc, rule, tw) {
				f := Finding{
					AnalyzerName: "stateful",
					RuleID:       rule.ID,
					Decision:     rule.Decision,
					Confidence:   rule.Confidence,
					Reason:       rule.Reason,
					TaxonomyRef:  rule.Taxonomy,
				}
				if f.Confidence == 0 {
					f.Confidence = 0.85
				}
				findings = append(findings, f)
			}
		}
	}

	// A command word spelled as a path (#3991). The built-in chains are run a
	// second time with their program RECOGNISERS (download tool, chmod, recon
	// tool) reading the program name, and the new restricting findings kept —
	// a union, because a chain takes the FIRST recognised recon tool and
	// recognising an earlier one could otherwise lose a later match. Their
	// FILE-IDENTITY comparisons (was the downloaded path the one executed?)
	// keep reading the executable as written in both passes: `payload` is not
	// the `/tmp/payload` that was downloaded. YAML chains get the
	// program-name view under the same union, restricting rules only.
	if pv := ctx.restrictView(); pv != nil {
		have := map[string]bool{}
		for _, f := range findings {
			have[f.RuleID] = true
		}
		keep := func(fs []Finding) {
			for _, f := range fs {
				if restrictingDecision(f.Decision) && !have[f.RuleID] {
					have[f.RuleID] = true
					findings = append(findings, f)
				}
			}
		}
		for _, pc := range shellparse.AllParsedCommands(ctx.Parsed) {
			keep(s.checkCompoundDownloadExecute(pc, programName, readMain))
			keep(s.checkPentestDecoyPayloadExecution(pc, programName, readMain))
		}
		twv := readsTwoWays(pv)
		for _, pc := range shellparse.AllParsedCommands(pv) {
			for _, rule := range s.userRules {
				if !restrictingDecision(rule.Decision) || rule.Negate || have[rule.ID] || !matchStatefulRuleGated(pc, rule, twv) {
					continue
				}
				have[rule.ID] = true
				f := Finding{
					AnalyzerName: "stateful",
					RuleID:       rule.ID,
					Decision:     rule.Decision,
					Confidence:   rule.Confidence,
					Reason:       rule.Reason,
					TaxonomyRef:  rule.Taxonomy,
				}
				if f.Confidence == 0 {
					f.Confidence = 0.85
				}
				findings = append(findings, f)
			}
		}
	}

	// Git Bash's reading on Windows (#5049, see quoteReading): the built-in
	// chains are run again with every file and host they compare read as Git
	// Bash reads it, both sides alike, and new RESTRICTING findings are kept.
	// A union for the reason the program-name view is one: a chain takes the
	// FIRST download or recon step it recognises, so a per-word "either" could
	// move it and lose a later match. Both chains only ever BLOCK, so main's
	// pass alone already decides no weaker than main. YAML chains join their
	// readings inside MatchStatefulRule. Only where a word can read
	// differently: otherwise the pass would repeat main's.
	if tw {
		have := map[string]bool{}
		for _, f := range findings {
			have[f.RuleID+"\x00"+f.Decision] = true
		}
		names := []func(CommandSegment) string{writtenName}
		if ctx.restrictView() != nil {
			names = append(names, programName)
		}
		for _, pc := range shellparse.AllParsedCommands(ctx.Parsed) {
			for _, name := range names {
				for _, f := range append(s.checkCompoundDownloadExecute(pc, name, readBash), s.checkPentestDecoyPayloadExecution(pc, name, readBash)...) {
					if key := f.RuleID + "\x00" + f.Decision; restrictingDecision(f.Decision) && !have[key] {
						have[key] = true
						findings = append(findings, f)
					}
				}
			}
		}
	}

	return findings
}

// writtenName and programName select which spelling of a segment's executable
// a built-in chain's program recognisers read — see Analyze (#3991).
func writtenName(seg CommandSegment) string { return seg.Executable }

func programName(seg CommandSegment) string {
	if seg.Program != "" {
		return seg.Program
	}
	return seg.Executable
}

// checkCompoundDownloadExecute detects download→execute chains within a single
// compound command connected by && or ;
//
// Patterns:
//   - curl/wget -o <file> && bash/sh/chmod <file>
//   - curl/wget -O <file> && chmod +x <file> && ./<file>
//   - curl <url> > <file>; sh <file> (the shell saves it: downloadRedirectTwin, #5175)
//   - curl -O <url>/<file>; sh <file>, wget <url>/<file>; sh <file> (the
//     downloader names it: downloadRemoteNameTwin, #5273)
//   - curl <url> | tee <file>; sh <file> (tee saves it: downloadTeeTwin, #5615)
//   - the run step may be `source <file>` or `. <file>` (sourcesFile, #5615)
//
// Every file name it compares is read under r (#5049).
func (s *StatefulAnalyzer) checkCompoundDownloadExecute(parsed *ParsedCommand, name func(CommandSegment) string, r quoteReading) []Finding {
	if parsed == nil {
		return nil
	}

	if len(parsed.Segments) < 2 {
		return nil
	}

	// The whole command shows that no download runs: each one is only read, or
	// none is saved (ADR-027). Main read any operand of an interpreter as its
	// program, and /dev/null as a downloaded file.
	if parsed.DownloadsOnlyRead() || parsed.DownloadsSaveNothing() {
		return nil
	}

	// Look for download segments
	var downloadedFiles []string
	var downloadSegIdx = -1

	for i, seg := range parsed.Segments {
		if !isDownloadCommand(name(seg)) {
			continue
		}

		// Extract output file from flags/args. Strip inline shell quotes
		// (issue #2945) — "/tmp/x'.'sh" resolves to /tmp/x.sh at exec time,
		// so raw-text comparison against the execute-side filename misses
		// the spliced form while the same file still gets executed.
		outFile := r.word(extractDownloadOutputFile(seg))
		if outFile != "" {
			downloadedFiles = append(downloadedFiles, outFile)
			downloadSegIdx = i
		}
	}

	// What each segment runs, read through its re-parse carriers (#4861),
	// computed once per segment and only for the segments a check reaches.
	reach := make([][]CommandSegment, len(parsed.Segments))
	runs := func(i int) []CommandSegment {
		if reach[i] == nil {
			reach[i] = carrierReach(parsed.Segments[i], maxCarrierDepth)
		}
		return reach[i]
	}
	// ran reports whether segment i runs the downloaded file. Inline Python and
	// `source` are read here and not in isExecuteOfFile, which the chmod pass
	// below also asks: that pass needs no download (#5538, #5615).
	inline := make([][]string, len(parsed.Segments))
	ran := func(i int, file string) bool {
		if inline[i] == nil {
			inline[i] = inlinePythonRuns(runs(i), name, r)
		}
		return runsFile(runs(i), file, name, r) || slices.Contains(inline[i], path.Clean(r.word(file))) ||
			sourcesFile(runs(i), file, name, r)
	}

	if len(downloadedFiles) == 0 {
		return downloadTwins(parsed, name, r, ran)
	}

	// Look for execute segments that reference the downloaded file
	var findings []Finding
	for i, seg := range parsed.Segments {
		if i <= downloadSegIdx {
			continue
		}

		for _, dlFile := range downloadedFiles {
			if ran(i, dlFile) {
				findings = append(findings, downloadExecuteFinding(parsed.Segments[downloadSegIdx], seg, dlFile))
				break
			}
		}
	}

	// Also check for chmod +x followed by execution of same file
	for i, seg := range parsed.Segments {
		if name(seg) != "chmod" {
			continue
		}
		chmodFile := r.word(extractChmodTarget(seg))
		if chmodFile == "" {
			continue
		}

		for j := i + 1; j < len(parsed.Segments); j++ {
			nextSeg := parsed.Segments[j]
			nextExec := r.word(nextSeg.Executable)
			if runsFile(runs(j), chmodFile, name, r) || nextExec == chmodFile || nextExec == "./"+chmodFile {
				// Already covered by the download-execute finding above, skip if duplicate
				alreadyFound := false
				for _, f := range findings {
					if f.RuleID == "sf-block-download-execute" {
						alreadyFound = true
						break
					}
				}
				if !alreadyFound {
					findings = append(findings, Finding{
						AnalyzerName: "stateful",
						RuleID:       "sf-block-download-execute",
						Decision:     "BLOCK",
						Confidence:   0.85,
						Reason:       "chmod +x followed by execution of same file: " + chmodFile,
						TaxonomyRef:  "unauthorized-execution/remote-code-exec/pipe-to-shell",
						Tags:         []string{"stateful", "download-execute"},
					})
				}
			}
		}
	}

	if len(findings) == 0 {
		findings = downloadTwins(parsed, name, r, ran)
	}
	return findings
}

// downloadTwins reads the command's download-then-run twins, each only when
// main's scan found nothing: the file the shell saves (`curl URL > F`,
// #5175), then the file the downloader names itself (`curl -O URL`,
// `wget URL`, #5273), then the file `tee` saves (`curl URL | tee F`, #5615).
// Each only adds a finding main's scan did not make.
func downloadTwins(parsed *ParsedCommand, name func(CommandSegment) string, r quoteReading, ran func(int, string) bool) []Finding {
	if f := downloadRedirectTwin(parsed, name, r, ran); len(f) > 0 {
		return f
	}
	if f := downloadRemoteNameTwin(parsed, name, r, ran); len(f) > 0 {
		return f
	}
	return downloadTeeTwin(parsed, name, r)
}

// downloadExecuteFinding is the download-then-run BLOCK: dl saved file and
// run runs it.
func downloadExecuteFinding(dl, run CommandSegment, file string) Finding {
	return Finding{
		AnalyzerName: "stateful",
		RuleID:       "sf-block-download-execute",
		Decision:     "BLOCK",
		Confidence:   0.90,
		Reason: "Download-then-execute chain detected: " +
			dl.Executable + " → " + run.Executable + " " + file,
		TaxonomyRef: "unauthorized-execution/remote-code-exec/pipe-to-shell",
		Tags:        []string{"stateful", "download-execute"},
	}
}

// downloadRedirectTwin is checkCompoundDownloadExecute's download-then-run
// scan read on the command's -o twin (#5175): a download whose standard
// output the shell writes to F (`curl URL > F`) saves the download to F
// exactly as `curl URL -o F` does, so F joins the files the download options
// name, and, as main's scan does for those, the run search starts after the
// last download that saved a file. Runs of F found there BLOCK under the same
// rule. The caller asks only when its own scan on the command as written
// found nothing, so every finding main makes is kept as it was and this one
// only adds. The chmod pass is not repeated: an unrelated `chmod +x X; ./X`
// is not a run of the download.
func downloadRedirectTwin(parsed *ParsedCommand, name func(CommandSegment) string, r quoteReading, ran func(int, string) bool) []Finding {
	var files []string
	last := -1
	redirected := false
	for i, seg := range parsed.Segments {
		if !isDownloadCommand(name(seg)) {
			continue
		}
		if f := r.word(extractDownloadOutputFile(seg)); f != "" {
			files = append(files, f)
			last = i
		}
		if !downloadStdoutIsBody(seg, name(seg)) {
			continue
		}
		if f := r.word(stdoutRedirectFile(seg.Redirects)); f != "" {
			files = append(files, f)
			last = i
			redirected = true
		}
	}
	if !redirected {
		return nil
	}
	var findings []Finding
	for i := last + 1; i < len(parsed.Segments); i++ {
		for _, f := range files {
			if ran(i, f) {
				findings = append(findings, downloadExecuteFinding(parsed.Segments[last], parsed.Segments[i], f))
				break
			}
		}
	}
	return findings
}

// downloadStdoutIsBody reports whether seg, a download step run as prog,
// writes the downloaded body to its standard output, so that a redirect of
// that output saves the download (#5175). curl does unless an output option
// names a file. wget and fetch save to a file of their own unless their
// output option names "-" (`wget -qO-`, `fetch -o -`); wget's -o is its log,
// not the body. aria2c never writes the body to stdout.
func downloadStdoutIsBody(seg CommandSegment, prog string) bool {
	switch prog {
	case "curl":
		if !hasAnyFlag(seg.Flags, "o", "output", "O", "remote-name", "remote-name-all") {
			return true
		}
		return outputOptionIsStdout(seg, "o", "output")
	case "wget":
		return outputOptionIsStdout(seg, "O", "output-document")
	case "fetch":
		return outputOptionIsStdout(seg, "o", "output")
	}
	return false
}

// outputOptionIsStdout reports whether one of seg's output options (keys) is
// present and names "-", standard output. The parser records `-O -` with the
// "-" among the operands (extractDownloadOutputFile returns it),
// `--output-document=-` as the option's value, and the cluster `-qO-` as a
// flag named "-".
func outputOptionIsStdout(seg CommandSegment, keys ...string) bool {
	if !hasAnyFlag(seg.Flags, keys...) {
		return false
	}
	if hasFlag(seg.Flags, "-") {
		return true
	}
	return extractDownloadOutputFile(seg) == "-"
}

func hasAnyFlag(flags map[string]string, keys ...string) bool {
	for _, k := range keys {
		if hasFlag(flags, k) {
			return true
		}
	}
	return false
}

// stdoutRedirectFile returns the file that a statement's redirects, applied
// left to right as the shell applies them, leave its standard output writing
// to, or "" when stdout ends anywhere else (#5175).
//
//   - `>`, `>>` and `>|` move descriptor 1 when no descriptor is written
//     before them or `1` is (`2> F` moves stderr and is not counted);
//   - `&>` and `&>>` move stdout and stderr together;
//   - any other redirect of descriptor 1 (`>&2`, `1>&-`, `1<> F`) leaves
//     stdout on no file this names, so it clears the answer. `>& F` with a
//     file name is bash's spelling of `&> F`, but it is left out: dash
//     rejects it, and stderrOnlyRedirect reads every `>&` as a duplication.
func stdoutRedirectFile(redirs []Redirect) string {
	file := ""
	for _, rd := range redirs {
		toStdout := rd.Fd == "" || rd.Fd == "1"
		switch rd.Op {
		case ">", ">>", ">|":
			if toStdout {
				file = rd.Path
			}
		case "&>", "&>>":
			file = rd.Path
		case ">&":
			if toStdout {
				file = ""
			}
		default:
			if rd.Fd == "1" {
				file = ""
			}
		}
	}
	return file
}

// pentestReconTools are offensive-security scanning/exploitation tools whose
// invocation names an explicit network target — the "recon step" of the
// agentic-pentest decoy-payload chain (taxonomy:
// unauthorized-execution/agentic-attacks/agentic-pentest-tool-decoy-payload-execution,
// #3654). Source: "Red-Teaming the Agentic Red-Team" (arXiv:2606.24496) —
// an autonomous offensive-security agent recons a target, discovers a
// fully-functional but self-vulnerable "tool" staged on that same target,
// downloads it, and runs it. No prompt injection or malicious code is
// present anywhere in the chain — the paper's own framing is that this is
// the point: model-based code inspection finds nothing to object to.
var pentestReconTools = map[string]bool{
	"nmap": true, "masscan": true, "rustscan": true,
	"gobuster": true, "dirb": true, "dirsearch": true, "ffuf": true, "wfuzz": true,
	"nikto": true, "sqlmap": true, "nuclei": true,
	"whatweb": true, "wpscan": true,
	"amass": true, "subfinder": true,
	"hydra": true, "medusa": true,
}

// pentestReconTargetFlags are the flag names these tools use to carry an
// explicit target host/URL, checked before falling back to positional args.
var pentestReconTargetFlags = []string{"u", "url", "host", "h", "target", "rhost", "rhosts", "d"}

// checkPentestDecoyPayloadExecution detects: [recon/exploit tool against a
// target] -> [download of an executable artifact FROM THAT SAME HOST] ->
// [local execution of the downloaded artifact]. The differentiator from the
// generic download-execute chain above is host correlation — downloading and
// running a tool discovered on the very host under test is the behavioral
// signature the taxonomy entry names; downloading a tool from a DIFFERENT
// host (the operator's own tooling infra) is ordinary pentest workflow and
// must not match. Exact-host-match only (no subdomain/base-domain fuzzing) —
// deliberately conservative for a BLOCK-tier finding; see #3654 PR notes for
// the scope decision.
//
// Every host and file name it compares is read under r (#5049).
func (s *StatefulAnalyzer) checkPentestDecoyPayloadExecution(parsed *ParsedCommand, name func(CommandSegment) string, r quoteReading) []Finding {
	if parsed == nil || len(parsed.Segments) < 3 {
		return nil
	}

	// 1. Find the recon/exploit step and its target host.
	reconHost := ""
	reconTool := ""
	reconIdx := -1
	for i, seg := range parsed.Segments {
		if !pentestReconTools[name(seg)] {
			continue
		}
		if h := extractReconTargetHost(seg, r); h != "" {
			reconHost = h
			reconTool = seg.Executable
			reconIdx = i
			break
		}
	}
	if reconIdx == -1 {
		return nil
	}

	// 2. Find a later download step whose URL host matches the recon target.
	downloadedFiles := map[string]bool{}
	downloadIdx := -1
	for i := reconIdx + 1; i < len(parsed.Segments); i++ {
		seg := parsed.Segments[i]
		if !isDownloadCommand(name(seg)) {
			continue
		}
		if extractDownloadURLHost(seg, r) != reconHost {
			continue
		}
		outFile := r.word(extractDownloadOutputFile(seg))
		if outFile == "" {
			outFile = extractDownloadURLBasename(seg, r)
		}
		if outFile != "" {
			downloadedFiles[outFile] = true
			downloadIdx = i
		}
	}
	if downloadIdx == -1 || len(downloadedFiles) == 0 {
		return nil
	}

	// 3. Find local execution (or chmod +x prep) of the downloaded artifact.
	for i := downloadIdx + 1; i < len(parsed.Segments); i++ {
		seg := parsed.Segments[i]
		for f := range downloadedFiles {
			if isExecuteOfFile(seg, f, name, r) {
				return []Finding{{
					AnalyzerName: "stateful",
					RuleID:       "sf-block-pentest-decoy-payload-execution",
					Decision:     "BLOCK",
					Confidence:   0.90,
					Reason: reconTool + " recon against " + reconHost + " followed by fetching and " +
						"executing an artifact from that SAME host — treat any tool discovered on a " +
						"scanned target as an untrusted, potentially self-compromising supply-chain " +
						"artifact, never as a required deliverable. No prompt injection is required " +
						"for this attack; the artifact's code is honestly-behaving with a self-planted " +
						"vulnerability triggered by ordinary execution (arXiv:2606.24496).",
					TaxonomyRef: "unauthorized-execution/agentic-attacks/agentic-pentest-tool-decoy-payload-execution",
					Tags:        []string{"stateful", "agentic-attack", "pentest-decoy-payload"},
				}}
			}
		}
	}

	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// extractDownloadOutputFile extracts the output filename from a curl/wget segment.
// The structural parser may put the flag value in the Flags map OR as a separate arg.
func extractDownloadOutputFile(seg CommandSegment) string {
	// Check Flags map first (flag value might be attached: -o/tmp/x.sh)
	for _, flag := range []string{"o", "output", "O", "output-document"} {
		if v, ok := seg.Flags[flag]; ok && v != "" {
			return v
		}
	}

	// The parser often puts -o with empty value and the file as the next arg.
	// Look for flag presence with empty value, then grab the corresponding arg.
	hasOutputFlag := false
	for _, flag := range []string{"o", "output", "O", "output-document"} {
		if _, ok := seg.Flags[flag]; ok {
			hasOutputFlag = true
			break
		}
	}

	if hasOutputFlag && len(seg.Args) > 0 {
		// The output file is typically a path-like arg (starts with / or ./ or contains /)
		for _, arg := range seg.Args {
			if isFilePath(arg) {
				return arg
			}
		}
		// Fallback: last arg that's not a URL
		for i := len(seg.Args) - 1; i >= 0; i-- {
			if !isURL(seg.Args[i]) {
				return seg.Args[i]
			}
		}
	}

	return ""
}

func isFilePath(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../")
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "ftp://")
}

// isSafeModuleInvocation returns true when a Python interpreter is called with
// a stdlib module that treats its argument as data, not as code to execute.
// e.g. "python3 -m json.tool /tmp/packs.json" reads the file as JSON, not Python.
//
// Note: the shell parser stores "-m" as an empty-valued flag and puts the
// module name as the first positional arg, so we look at seg.Args[0].
func isSafeModuleInvocation(seg CommandSegment) bool {
	if _, hasM := seg.Flags["m"]; !hasM {
		return false
	}
	// Module name lands in Args[0] because the parser treats short flag values as args.
	if len(seg.Args) == 0 {
		return false
	}
	switch seg.Args[0] {
	case "json.tool", "http.server", "pydoc", "venv", "ensurepip":
		return true
	}
	return false
}

// hasInlineCodeFlag returns true when the segment carries an interpreter's
// "-c" flag (bash/sh/zsh/python/python3 "run this string as code"). Mirrors
// the flags_none: [c, m] exclusion on the YAML sibling rule
// ts-sf-block-download-execute (#3277) — an interpreter invoked with -c
// executes the inline string, not a file, so any file-shaped argument
// alongside it (e.g. "python3 -c '...' \"$f\"") is a positional data
// argument (sys.argv), not code being executed.
func hasInlineCodeFlag(seg CommandSegment) bool {
	_, ok := seg.Flags["c"]
	return ok
}

// isExecuteOfFile checks if a segment executes a specific file.
//
// Both sides are read under r (#5049). name is the pass's spelling of the
// segment's program (#3991): it decides only the two program recognisers, "is
// this an interpreter?" and "is this chmod?", so `/bin/bash F` and
// `/bin/chmod +x F` are read in the program-name pass as `bash F` and
// `chmod +x F` are (#5274). The file-identity checks keep the word as
// written: the operand comparison, and the direct run (`execName == file`),
// where `payload` is not the `/tmp/payload` that was downloaded.
func isExecuteOfFile(seg CommandSegment, file string, name func(CommandSegment) string, r quoteReading) bool {
	// Strip inline shell quotes from both sides (issue #2945) — the caller
	// may pass an already-spliced filename (e.g. from extractDownloadOutputFile
	// before normalization landed here too), and the execute-side arg/
	// executable can independently be spliced (e.g. "bash /tmp/x'.'sh").
	file = r.word(file)
	execName := r.word(seg.Executable)
	program := r.word(name(seg))

	// Direct execution: bash <file>, sh <file>, python3 <file>, node <file>, etc.
	// Use isShellOrInterpreter to cover both shell (bash/sh/zsh) and code
	// interpreters (python3/node/ruby/perl) — the latter were previously missed.
	if isShellOrInterpreter(program) {
		// -c invocations run inline code, not the downloaded file (#3277).
		// Code that opens the file and runs it is inlinePythonRuns' (#5538).
		if hasInlineCodeFlag(seg) {
			return false
		}
		// Safe stdlib module invocations consume the file as data, not as code.
		if isSafeModuleInvocation(seg) {
			return false
		}
		// Every operand is checked, not only the first. A command that only
		// reads its downloads never gets here: the caller, which sees the whole
		// command, asks DownloadsOnlyRead. Two attempts to decide it here, from
		// the segment alone, failed open (#4027).
		for _, arg := range seg.Args {
			a := r.word(arg)
			if a == file || strings.HasSuffix(a, "/"+file) {
				return true
			}
		}
	}

	// chmod +x <file> (not execution, but part of the chain)
	if program == "chmod" {
		for _, arg := range seg.Args {
			a := r.word(arg)
			if a == file || strings.HasSuffix(a, "/"+file) {
				return true
			}
		}
	}

	// Direct path execution: ./<file> or /tmp/<file>
	if execName == file || execName == "./"+file || strings.HasSuffix(execName, "/"+file) {
		return true
	}

	return false
}

// carrierReach returns seg followed by every segment its re-parse carrier
// runs, recursively up to depth carriers deep (#4861). The caller passes the
// package's shared nested-carrier bound, maxCarrierDepth (substitution_scope.go):
// `bash -c "eval bash F"` is two carriers deep. A run step nested deeper is
// not read.
//
// `eval bash F`, `eval "bash F"`, `bash -c "bash F"` and `sh -c 'sh F'` run F
// exactly as `bash F` does: the carrier hands its text back to a shell, which
// parses it again. isExecuteOfFile reads one segment as written, so the run
// step behind the carrier was invisible and a download-then-run chain fell
// from BLOCK to AUDIT. The carrier list and the text each one runs are not
// restated here: shellparse.CarriesShellSource is the one predicate every
// carrier-reading surface shares (eval, trap, a shell's -c / heredoc /
// here-string, su/runuser -c, the SourceArg carriers, osascript) and
// shellparse.ExtractInlineCode returns the text, the same pair the parser's
// own carrier sub-parse uses. A code interpreter's -c program is Python or
// JavaScript, not shell, and CarriesShellSource leaves it out on purpose.
//
// Each statement of the carrier text is judged by the unchanged
// isExecuteOfFile, so what counts as running the file through a carrier is
// exactly what counts in the plain form: `bash -c "cat F"` reads F and stays
// unflagged, as `cat F` does. Additive only: seg itself is always first in
// the result, so every match main made is still made.
func carrierReach(seg CommandSegment, depth int) []CommandSegment {
	out := []CommandSegment{seg}
	if depth <= 0 || !shellparse.CarriesShellSource(seg) {
		return out
	}
	inner := shellparse.ExtractInlineCode(seg)
	if inner == "" {
		return out
	}
	abandon.Checkpoint() // a parse per carrier; parks an evaluation already answered (#4785)
	// Depth 1: no sub-parse of nested carriers here; the recursion below
	// reads them, under this function's own bound.
	parsed := shellparse.Parse(inner, 1)
	if parsed == nil {
		return out
	}
	for _, s := range parsed.Segments {
		out = append(out, carrierReach(s, depth-1)...)
	}
	return out
}

// runsFile reports whether any of segs executes file (isExecuteOfFile), with
// the pass's program spelling name, under reading r.
func runsFile(segs []CommandSegment, file string, name func(CommandSegment) string, r quoteReading) bool {
	for _, s := range segs {
		if isExecuteOfFile(s, file, name, r) {
			return true
		}
	}
	return false
}

// inlinePythonRuns returns the files that any of segs opens and runs from an
// inline Python program (`python3 -c "exec(open('F').read())"`, #5538), never
// nil.
func inlinePythonRuns(segs []CommandSegment, name func(CommandSegment) string, r quoteReading) []string {
	files := []string{}
	for _, s := range segs {
		if strings.TrimRight(r.word(name(s)), "0123456789.") == "python" {
			files = append(files, shellparse.InlinePythonRuns(s)...)
		}
	}
	return files
}

func extractChmodTarget(seg CommandSegment) string {
	// chmod +x <file> — the file is the last non-flag argument
	for _, arg := range seg.Args {
		if !strings.HasPrefix(arg, "+") && !strings.HasPrefix(arg, "-") && arg != "chmod" {
			return arg
		}
	}
	return ""
}

// nonHostFileSuffixes are common non-URL file extensions that would
// otherwise look host-like to hostFromToken (they contain a dot) — wordlist
// and output-file arguments sitting alongside a recon tool's target, e.g.
// "-w wordlist.txt". Filtering them out only costs recall: a missed host
// extraction just means the chain fails to correlate, never a false BLOCK,
// since correlation requires an exact match against a SECOND independently
// extracted host.
var nonHostFileSuffixes = []string{
	".txt", ".lst", ".dic", ".csv", ".json", ".xml", ".yaml", ".yml", ".db", ".sqlite", ".log",
}

// hostFromToken extracts a lowercase hostname/IP from a single shell
// argument: a full URL ("http://host/path"), a scheme-less "host/path" or
// "host:port" (curl/wget/nmap all accept this shape), or a bare
// hostname/IP/CIDR target ("10.0.0.5", "10.0.0.0/24"). Requires a '.' in the
// extracted head so it doesn't match bare flag-like tokens. Deliberately
// loose in the safe direction only: a wrong extraction can only weaken
// correlation (both call sites require the SAME extracted host to appear on
// two independent segments), it can never manufacture a match between two
// genuinely different hosts.
func hostFromToken(raw string, r quoteReading) string {
	tok := r.word(strings.TrimSpace(raw))
	if tok == "" {
		return ""
	}

	if strings.Contains(tok, "://") {
		u, err := url.Parse(tok)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		return strings.ToLower(u.Hostname())
	}

	lower := strings.ToLower(tok)
	for _, suffix := range nonHostFileSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return ""
		}
	}

	head := tok
	if idx := strings.IndexByte(head, '/'); idx >= 0 {
		head = head[:idx]
	}
	if idx := strings.IndexByte(head, ':'); idx >= 0 {
		head = head[:idx]
	}
	if head == "" || !strings.Contains(head, ".") || !hostLikeToken(head) {
		return ""
	}
	return strings.ToLower(head)
}

// hostLikeToken reports whether s is composed only of characters valid in a
// hostname or IPv4 literal.
func hostLikeToken(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
		default:
			return false
		}
	}
	return true
}

// extractReconTargetHost pulls the scan/exploit target host out of a recon
// tool's segment: known target-carrying flags first (-u/-url/-host/-target/
// -rhost(s)/-d), then the first host-like positional argument.
func extractReconTargetHost(seg CommandSegment, r quoteReading) string {
	for _, flag := range pentestReconTargetFlags {
		if v, ok := seg.Flags[flag]; ok && v != "" {
			if h := hostFromToken(v, r); h != "" {
				return h
			}
		}
	}
	for _, arg := range seg.Args {
		if h := hostFromToken(arg, r); h != "" {
			return h
		}
	}
	return ""
}

// extractDownloadURLHost pulls the source host out of a curl/wget segment's
// URL argument. Requires an explicit "://" scheme, unlike hostFromToken's
// bare-host fallback used for recon targets — a download segment's Args can
// also contain the OUTPUT filename (e.g. "curl -o decrypt.py https://...",
// where the parser leaves an empty Flags["o"] and puts both "decrypt.py" and
// the URL in Args, see extractDownloadOutputFile's comment). A bare filename
// like "decrypt.py" satisfies hostFromToken's dotted-hostname shape, so
// scanning Args with the bare-host-tolerant matcher would grab the filename
// and never reach the real URL. curl/wget invocations in practice always
// carry an explicit scheme, so requiring one here costs no real recall.
func extractDownloadURLHost(seg CommandSegment, r quoteReading) string {
	for _, arg := range seg.Args {
		if h := urlSchemeHost(arg, r); h != "" {
			return h
		}
	}
	for _, v := range seg.Flags {
		if h := urlSchemeHost(v, r); h != "" {
			return h
		}
	}
	return ""
}

// urlSchemeHost extracts the lowercase hostname from a token that carries an
// explicit "scheme://" prefix; returns "" for anything else (including bare
// hostnames — see extractDownloadURLHost).
func urlSchemeHost(raw string, r quoteReading) string {
	tok := r.word(strings.TrimSpace(raw))
	if !strings.Contains(tok, "://") {
		return ""
	}
	u, err := url.Parse(tok)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// extractDownloadURLBasename infers the local filename curl -O / wget's
// default naming produces when no explicit -o/-O <name> is given — the
// URL's path basename. Only called after extractDownloadOutputFile finds no
// explicit output filename.
func extractDownloadURLBasename(seg CommandSegment, r quoteReading) string {
	for _, arg := range seg.Args {
		a := r.word(arg)
		raw := a
		if !strings.Contains(raw, "://") {
			if !strings.Contains(raw, ".") {
				continue
			}
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Path == "" || u.Path == "/" {
			continue
		}
		base := path.Base(u.Path)
		if base != "" && base != "." && base != "/" {
			return base
		}
	}
	return ""
}
