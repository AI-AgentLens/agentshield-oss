package analyzer

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Python deletes judged by target (#5212, ADR-022).
//
// sem-block-python-rmtree used to BLOCK on the call alone, so
// `os.remove('/tmp/x')` BLOCKed while `rm /tmp/x` was recorded. A delete now
// BLOCKs only when the command names a dangerous target: the root, a system
// path, a home directory itself, ~/.agentshield, or (through
// ctx.MaterializedPaths and the engine's own check) a protected path.
//
// The evidence is every path-shaped TOKEN of the program text, wherever it
// sits. Python's quoting is not read on purpose: a version that lexed string
// literals lost the target whenever it misread a quote (`rmtree(\"/\")` in a
// double-quoted -c payload), and lost it silently. Here a spelling nobody
// thought of can only add evidence. Variables are not traced. A target nothing
// in the command names is AUDIT (sem-audit-python-delete): "unrecognised" is
// not evidence.

var pythonDeleteCalls = []string{"shutil.rmtree", "os.remove", "os.unlink"}

var pythonInterpreters = []string{"python", "python3", "python2"}

type pythonDeleteVerdict int

const (
	pythonNoDelete pythonDeleteVerdict = iota
	pythonDeleteUnjustified
	pythonDeleteDangerous
)

// judgePythonDelete reads the Python programs the command runs that delete
// something, with what the shell hands them. The second result is every path
// they name, for the protected-path check, which alone knows the patterns.
func judgePythonDelete(ctx *AnalysisContext, parsed *ParsedCommand, raw string) (pythonDeleteVerdict, []string) {
	var text strings.Builder
	for _, code := range indirectPrograms(parsed, raw, pythonInterpreters) {
		if pythonCodeContainsAny(code, pythonDeleteCalls) {
			text.WriteString(code + "\n")
		}
	}
	if text.Len() == 0 {
		return pythonNoDelete, nil
	}
	addWord := func(word string) {
		text.WriteString(word + "\n")
		if !strings.Contains(word, "(") { // else it is the -c program itself
			text.WriteString(shellQuotes.Replace(word) + "\n") // /et""c
		}
	}
	// The argv words, and the variables set for the program that it names:
	// `D=/etc python3 -c '… os.environ["D"] …'`, `export D=…`, `env D=…`.
	names := map[string]bool{}
	for _, m := range pyQuotedNameRe.FindAllStringSubmatch(text.String(), -1) {
		names[m[1]] = true
	}
	for _, m := range pyShellVarRe.FindAllStringSubmatch(raw, -1) {
		if names[m[1]] {
			addWord(m[2])
		}
	}
	for _, seg := range allSegments(parsed) {
		if slices.Contains(pythonInterpreters, seg.Executable) {
			for _, word := range seg.Args {
				addWord(word)
			}
			for _, value := range seg.Flags {
				addWord(value)
			}
		}
	}
	paths := pythonNamedPaths(expandAssigned(text.String(), ctx.Assignments))
	if slices.ContainsFunc(paths, dangerousDeleteTarget) {
		return pythonDeleteDangerous, paths
	}
	return pythonDeleteUnjustified, paths
}

var shellQuotes = strings.NewReplacer(`"`, "", "'", "")

var (
	pyQuotedNameRe = regexp.MustCompile(`['"]([A-Za-z_]\w*)\\*['"]`)
	pyShellVarRe   = regexp.MustCompile(`(?:^|[\s;&|(])([A-Za-z_]\w*)=((?:"[^"]*"|'[^']*'|[^\s;])+)`)
)

// expandAssigned fills in the command's own constant assignments, which the
// shell expands in a double-quoted payload or an unquoted heredoc:
// `D=/; python3 -c "…rmtree('$D')"`.
func expandAssigned(s string, assignments []Assignment) string {
	assigned := make(map[string]string, len(assignments))
	for _, a := range assignments {
		if len(a.Value) <= 1024 { // longer is no path, and repeats of it add up
			assigned[a.Name] = a.Value
		}
	}
	return os.Expand(s, func(name string) string {
		if v, ok := assigned[name]; ok {
			return v
		}
		return "${" + name + "}"
	})
}

// pyRewrites give a path one spelling before the text is cut into tokens. In
// each, `[\\'"]` is a quote with the backslashes a shell payload may hold.
var pyRewrites = []struct {
	re   *regexp.Regexp
	with string
}{
	// Escapes inside a string, and a Windows drive (its root is a root).
	{regexp.MustCompile(`\\+(?:x2[fF]|057)`), "/"},
	{regexp.MustCompile(`\b[A-Za-z]:[\\/]+`), "/"},
	{regexp.MustCompile(`\\+[nrt]`), "\n"},
	{regexp.MustCompile(`\\+(\w)`), "/$1"},
	{regexp.MustCompile(`\bos\.(?:path\.)?sep\b`), "'/'"},
	// The home directory, then what is joined to it: `join(~, '.ssh')`,
	// `~ + '/.ssh'`, `~ / '.ssh'`, `{~}/.ssh`.
	{regexp.MustCompile(`\$(?:HOME\b|\{HOME\})`), "~"},
	{regexp.MustCompile(`[\w.]*(?:\bPath\.home\(\s*\)` +
		`|\bexpand(?:user|vars)\(\s*[rbfu]?[\\'"]+~[\\'"]+\s*\)` +
		`|\bPath\(\s*[\\'"]+~[\\'"]+\s*\)\.expanduser\(\s*\)` +
		`|\benviron\[\s*[\\'"]+(?:HOME|USERPROFILE)[\\'"]+\s*\]` +
		`|\b(?:environ\.get|getenv)\(\s*[\\'"]+(?:HOME|USERPROFILE)[\\'"]+[^()]*\))`), "~"},
	{regexp.MustCompile(`\bjoin\(\s*~\s*,\s*[rbfu]?[\\'"]+`), "(~/"},
	{regexp.MustCompile(`~[\s)]*(?:\+\s*[rbfu]?[\\'"]+/|/ *[rbfu]?[\\'"]+)`), "~/"},
	{regexp.MustCompile(`~[\s)]*\}/`), "~/"},
	{regexp.MustCompile(`~\.(\w+\()`), "~ $1"}, // Path.home().iterdir()
	// The bin directories of a PATH list: '/usr/bin:/bin' (golden row 0506f76f).
	{regexp.MustCompile(`:/[\w./-]*\bs?bin\b`), ":"},
	{regexp.MustCompile(`/[\w./-]*\bs?bin:`), ":"},
}

var (
	pyTokenRe = regexp.MustCompile(`[\p{L}\p{N}_./~*?%@-]+`)

	// A lone '/' is usually a separator, so it alone needs a context. It is
	// not a path as an argument of these string methods (golden row 096ef652,
	// `p.replace('/','_')`) or as the receiver of join (golden row
	// f66f8021).
	pySeparatorArgRe = regexp.MustCompile(`\.(?:replace|r?split|[lr]?strip|r?partition|count|r?find|startswith|endswith)\([^()]*`)
	pyLoneSlashRe    = regexp.MustCompile(`([\\'"])/([\\'"])`)
	pySlashJoinRe    = regexp.MustCompile(`[\\'"]/[\\'"]+\.join\(`)
)

// pythonNamedPaths returns every absolute or home-anchored token of a
// program's text.
func pythonNamedPaths(text string) []string {
	for _, r := range pyRewrites {
		text = r.re.ReplaceAllString(text, r.with)
	}
	text = pySeparatorArgRe.ReplaceAllStringFunc(text, func(call string) string {
		return pyLoneSlashRe.ReplaceAllString(call, "$1$2")
	})
	text = pySlashJoinRe.ReplaceAllString(text, "(")
	var paths []string
	for _, at := range pyTokenRe.FindAllStringIndex(text, -1) {
		token := text[at[0]:at[1]]
		if token[0] != '/' && token[0] != '~' ||
			path.Clean(token) == "/" && !loneSlashIsPath(text[:at[0]], token, text[at[1]:]) {
			continue
		}
		paths = append(paths, token)
	}
	return paths
}

// loneSlashIsPath reports whether a token that is only the root stands where
// a path does: opening a string, an argument, a value or a line. What is left
// is division, a comment's or URL's '//' (golden row 9676d94e), a regex class
// `[/,+]` (6d54b96d), and the '/' between the parts of a path:
// `d + '/' + name`, f"{d}/{name}" (TestPythonDelete_OtherTargetIsRecorded).
func loneSlashIsPath(before, token, after string) bool {
	if before == "" {
		return true
	}
	if after == "" || after[0] == ' ' && token != "/" {
		return false
	}
	switch before[len(before)-1] {
	case '(', ',', '=':
		return true
	case '\n':
		return after[0] == '\n' && token == "/"
	case ' ': // the last of `'/tmp/a /'.split()`
		return strings.ContainsAny(after[:1], `\'"`)
	case '\'', '"':
		opening := strings.TrimRight(before[max(0, len(before)-16):], "\\'\" rbfu")
		return !strings.HasSuffix(opening, "+")
	}
	return false
}

// userTreeRe is a home directory itself, the directory that holds them all, or
// anything in a home's .agentshield.
var userTreeRe = regexp.MustCompile(`^/(?:Users|home)$|^(?:~|/(?:Users|home)/[^/]+|/root)(?:/\.agentshield(?:/.*)?|/\*{1,2})?$`)

// dangerousDeleteTarget reports whether deleting p destroys the system or the
// user's home. System paths are isSystemPath's, the classifier the shell-side
// checks use.
func dangerousDeleteTarget(p string) bool {
	p = path.Clean(p)
	if rest := strings.TrimPrefix(p, "/private"); strings.HasPrefix(rest, "/") {
		p = rest // macOS keeps /etc, /var and /tmp there
	}
	if strings.HasPrefix(p, "/var/folders/") || strings.HasPrefix(p, "/var/tmp/") {
		return false // temp directories, as for rm
	}
	// Everything under a wildcard component is what the component's parent
	// holds: '/**/*.log' walks the disk.
	for _, wild := range []string{"/**", "/*/"} {
		if i := strings.Index(p, wild); i >= 0 {
			p = p[:i] + "/*"
		}
	}
	if isRootTarget(p) || userTreeRe.MatchString(p) || isShredTargetDevice(p) {
		return true
	}
	// A file in /bin, /sbin or Homebrew's bin is usually the program a script
	// runs: '/bin/bash' (golden row 5fa2fefa). `rm -rf` of one is AUDIT too;
	// under /usr it BLOCKs. '/bin/' is the directory, even where a script only
	// means the prefix of a name (c087aea9 and 9aba5221 stay BLOCK for it).
	if binFileRe.MatchString(p) {
		return false
	}
	return isSystemPath(p)
}

var binFileRe = regexp.MustCompile(`^(?:/opt/homebrew)?/s?bin/[^*]*$`)
