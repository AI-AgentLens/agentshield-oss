package analyzer

import (
	"path"
	"strings"
)

// The file a downloader names itself (#5273).
//
// `curl -o F URL; bash F` BLOCKs by sf-block-download-execute. `curl -O URL;
// bash F`, where F is the last path segment of URL, saved the same file under
// the name curl takes from the URL, and it decided AUDIT: extractDownloadOutputFile
// reads -O as wget's "-O FILE", so for curl it found no file and the chain was
// never armed. `wget URL` with no -O saves to that name too and was not read
// at all. remoteNameFiles returns the files those default namings produce, and
// downloadRemoteNameTwin runs the download-then-run scan with them added. A
// raise happens only where the same flow written with -o F (curl) or -O F
// (wget) already BLOCKs.
//
// Every spelling this cannot name exactly names nothing, so it can only miss
// a chain, never invent one:
//   - an argv with an option outside curl's or wget's option tables, or with a
//     word that starts with an expansion, is unreadable (the option tables are
//     egress_allowlist.go's, so option arity is read the way the egress check
//     reads it);
//   - curl -J / --remote-header-name, wget --content-disposition and
//     --trust-server-names: the server picks the name;
//   - curl -K / --config and wget -e / --execute / --config: options the argv
//     does not show;
//   - curl -T / --upload-file: the URL is an upload target;
//   - wget -r, -m, -p, -x and --protocol-directories save under host
//     directories, -E / --adjust-extension may append .html,
//     --restrict-file-names rewrites the name, and --spider / --delete-after
//     keep no file;
//   - a name with %, a glob ([]{}*), an expansion or no last segment
//     (`https://h/`, where wget saves index.html).
//
// Naming, measured or cited:
//   - curl drops the query and the fragment: `curl -O 'http://127.0.0.1:P/inst.sh?x=1'`,
//     `…/inst.sh#frag` and `--remote-name-all '…/inst.sh?a=b&c=d'` each saved
//     inst.sh (curl 8.7.1, macOS, 2026-12-21).
//   - curl pairs output options with URLs in order, wherever they are
//     written: `curl URL -O` saved inst.sh. --remote-name-all applies only to
//     URLs written after it: `curl URL --remote-name-all` saved nothing,
//     `curl --remote-name-all URL` saved inst.sh. --output-dir D saves D/inst.sh.
//   - wget keeps the query: the GNU Wget manual, --restrict-file-names, says
//     Windows mode "uses '@' instead of '?' to separate the query portion of
//     the file name from the rest", so on unix the local name is
//     `inst.sh?x=1`. -P / --directory-prefix D saves D/<name>.
//
// Not modelled, as main's -o reading does not model it either: a name that
// already exists (wget then saves inst.sh.1), and a ~/.curlrc or ~/.wgetrc
// that moves the output.

// remoteNameFiles returns the files a curl or wget download step saves under
// a name it takes from the URL, read under r. prog is the pass's program name
// for seg.
func remoteNameFiles(seg CommandSegment, prog string, r quoteReading) []string {
	if prog != "curl" && prog != "wget" {
		return nil
	}
	words := make([]string, len(seg.RawWords))
	for i, w := range seg.RawWords {
		words[i] = r.word(w)
	}
	if prog == "curl" {
		return curlRemoteNameFiles(words)
	}
	return wgetRemoteNameFiles(words)
}

// curlRemoteOp is one curl operation (the words between --next separators).
// outputs holds the operation's output options in order, true for a remote
// name (-O) and false for a named file (-o F, --out-null); curl gives the
// n-th URL the n-th output option. allFrom[i] says --remote-name-all was in
// force when URL i was written.
type curlRemoteOp struct {
	outputs []bool
	urls    []string
	allFrom []bool
	all     bool
	header  bool
	dir     string
	upload  bool
}

func curlRemoteNameFiles(words []string) []string {
	ops := []*curlRemoteOp{{}}
	op := ops[0]
	addURL := func(u string) {
		op.urls = append(op.urls, u)
		op.allFrom = append(op.allFrom, op.all)
	}
	// value handles one value-taking option; false: the argv is unreadable.
	value := func(name, v string) bool {
		if (name == "url" || name == "output-dir") && isDynamicWord(v) {
			return false
		}
		switch name {
		case "output":
			op.outputs = append(op.outputs, false)
		case "url":
			addURL(v)
		case "output-dir":
			op.dir = v
		case "upload-file":
			op.upload = true
		case "config":
			return false
		}
		return true
	}
	flag := func(name string) {
		switch name {
		case "remote-name":
			op.outputs = append(op.outputs, true)
		case "out-null":
			op.outputs = append(op.outputs, false)
		case "remote-name-all":
			op.all = true
		case "no-remote-name-all":
			op.all = false
		case "remote-header-name":
			op.header = true
		case "next":
			// --remote-name-all is an operation's own setting: curl keeps it
			// per operation config, so a new operation starts without it.
			op = &curlRemoteOp{}
			ops = append(ops, op)
		}
	}

	endOfOptions := false
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !endOfOptions && isDynamicWord(w) {
			return nil
		}
		switch {
		case endOfOptions || w == "-" || !strings.HasPrefix(w, "-"):
			addURL(w)
		case w == "--":
			endOfOptions = true
		case strings.HasPrefix(w, "--"):
			name := w[2:]
			switch {
			case curlNoTransfer[name]:
				return nil
			case curlValueLong[name]:
				if i+1 >= len(words) {
					break
				}
				i++
				if !value(name, words[i]) {
					return nil
				}
			case curlBoolLong[name] || strings.HasPrefix(name, "no-") && curlBoolLong[name[3:]]:
				flag(name)
			default:
				return nil
			}
		default:
			cluster := []rune(w[1:])
			for j, c := range cluster {
				name, known := curlShortLong[c]
				if !known || curlNoTransfer[name] {
					return nil
				}
				if !curlValueLong[name] {
					flag(name)
					continue
				}
				v := string(cluster[j+1:])
				if v == "" {
					if i+1 >= len(words) {
						break
					}
					i++
					v = words[i]
				}
				if !value(name, v) {
					return nil
				}
				break
			}
		}
	}

	var files []string
	for _, op := range ops {
		if op.header || op.upload || isDynamicWord(op.dir) {
			continue
		}
		for i, u := range op.urls {
			remote := op.allFrom[i]
			if i < len(op.outputs) {
				remote = op.outputs[i]
			}
			if !remote {
				continue
			}
			if name := urlRemoteName(u, false); name != "" {
				files = append(files, joinDir(op.dir, name))
			}
		}
	}
	return files
}

// wgetSkipLong / wgetSkipShort are the wget options under which the saved
// name is not the URL's last segment in the working directory (or -P), or
// no file is kept, or the argv does not show every option in force.
var wgetSkipLong = setOf("output-document", "recursive", "mirror", "page-requisites",
	"force-directories", "protocol-directories", "content-disposition", "trust-server-names",
	"adjust-extension", "html-extension", "restrict-file-names", "spider", "delete-after",
	"execute", "config")

var wgetSkipShort = runeSet('O', 'r', 'm', 'p', 'x', 'E', 'e')

func wgetRemoteNameFiles(words []string) []string {
	var urls []string
	dir := ""
	endOfOptions := false
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !endOfOptions && isDynamicWord(w) {
			return nil
		}
		switch {
		case endOfOptions || w == "-" || !strings.HasPrefix(w, "-"):
			urls = append(urls, w)
		case w == "--":
			endOfOptions = true
		case strings.HasPrefix(w, "--"):
			name, v, hasValue := strings.Cut(w[2:], "=")
			switch {
			case wgetSkipLong[name]:
				return nil
			case wgetValueLong[name]:
				if !hasValue {
					if i+1 >= len(words) {
						return nil
					}
					i++
					v = words[i]
				}
				if name == "directory-prefix" {
					dir = v
				}
			case wgetBoolLong[name] || strings.HasPrefix(name, "no-") && wgetBoolLong[name[3:]]:
			default:
				return nil
			}
		default:
			cluster := []rune(w[1:])
			for j, c := range cluster {
				if wgetSkipShort[c] || wgetShortNoTransfer[c] {
					return nil
				}
				if wgetShortBool[c] {
					continue
				}
				if !wgetShortValue[c] {
					return nil
				}
				v := string(cluster[j+1:])
				if v == "" {
					if i+1 >= len(words) {
						return nil
					}
					i++
					v = words[i]
				}
				if c == 'P' {
					dir = v
				}
				break
			}
		}
	}
	if isDynamicWord(dir) {
		return nil
	}
	var files []string
	for _, u := range urls {
		if name := urlRemoteName(u, true); name != "" {
			files = append(files, joinDir(dir, name))
		}
	}
	return files
}

// urlRemoteName is the local name a downloader gives URL u by default: its
// last path segment. curl drops the query; wget (keepQuery) keeps it, joined
// by '?'. "" when that name is not known exactly (see the file comment).
func urlRemoteName(u string, keepQuery bool) string {
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		if keepQuery {
			return ""
		}
		rest = rest[:i]
	}
	query := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest, query = rest[:i], rest[i+1:]
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return ""
	}
	p := rest[slash:]
	name := p[strings.LastIndexByte(p, '/')+1:]
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "%[]{}*$`\\") {
		return ""
	}
	if keepQuery && query != "" {
		for _, c := range query {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("=&._-", c)) {
				return ""
			}
		}
		name += "?" + query
	}
	return name
}

// joinDir places a saved name under an output directory, "" being the
// working directory.
func joinDir(dir, name string) string {
	if dir == "" {
		return name
	}
	return path.Join(dir, name)
}

// downloadRemoteNameTwin is checkCompoundDownloadExecute's scan read with the
// files the downloaders name themselves (#5273) added to each download's
// saved files. As main's scan does, the run search starts after the last
// download that saved a file. The caller asks only when its own scan found
// nothing, so every finding main makes is kept as it was and this one only
// adds. The chmod pass is not repeated: isExecuteOfFile already counts
// `chmod +x F` on the downloaded file as a run step.
func downloadRemoteNameTwin(parsed *ParsedCommand, name func(CommandSegment) string, r quoteReading, ran func(int, string) bool) []Finding {
	var files []string
	last := -1
	named := false
	for i, seg := range parsed.Segments {
		prog := name(seg)
		if !isDownloadCommand(prog) {
			continue
		}
		if f := r.word(extractDownloadOutputFile(seg)); f != "" {
			files = append(files, f)
			last = i
		}
		if downloadStdoutIsBody(seg, prog) {
			if f := r.word(stdoutRedirectFile(seg.Redirects)); f != "" {
				files = append(files, f)
				last = i
			}
		}
		if rn := remoteNameFiles(seg, prog, r); len(rn) > 0 {
			files = append(files, rn...)
			last = i
			named = true
		}
	}
	if !named {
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
