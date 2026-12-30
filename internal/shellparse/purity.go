package shellparse

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// CommandLineIsPure reports whether every command in command is on a closed
// list of commands that never run their input as a program. It is the gate
// for the doc-text exemptions (#3798, Gary 2026-09-23, "strict purity"): the
// inertness labels (is_doc_text, in_heredoc, in_interpreter_heredoc) and the
// data-text positions (heredoc_body, quoted_program_arg,
// interp_heredoc_literal) apply only to a pure command line.
//
// # Why an allowlist here, when the rule is "only deny what you can justify"
//
// The exemptions used to be granted from statement SHAPE and withdrawn per
// known executor channel: pipe (#3797), write-then-execute (#3800), command
// substitution (#3814), indirect executors (#3798), executed substitution
// output (#3976). Each missed channel was a silent fail-open found only by
// adversarial review, one issue and one PR each, five times. That set is not
// enumerable. The set of commands that never run their input is: cat, echo,
// git commit, gh issue comment and a few dozen more. An unknown command
// voids the EXEMPTION, not the command: the rule that matched attack text
// still has to match for anything to block, so this changes which exceptions
// apply, never the basis for a denial.
//
// Measured before landing, on 4,594 real agent commands (3 days of the local
// audit log): stripping every exemption flips 30 to BLOCK, all in five shapes
// this list keeps (heredoc to a file, interpreter-heredoc literals, the commit
// idiom, gh --body, printf to a file). What the strict gate still costs is
// reported in the PR.
//
// # The closed list
//
//   - pureCommands: always pure (file and text utilities, git/gh read and
//     write subcommands handled separately below).
//   - git and gh: pure only for listed subcommands and without `git -c`
//     (which can set an alias or pager to a shell command).
//   - find, sed, awk: pure unless their arguments use the construct that
//     executes (-exec/-ok, the e command or s///e flag, system()/pipes).
//   - Code interpreters (python*, node, ruby, perl): pure only when the
//     program is a quoted heredoc on stdin that interpHeredocExecFree accepts
//     (the same exec-free analysis interp_heredoc_literal already uses). A nil
//     callback means interpreters are never pure.
//   - Anything else — shells, eval, source, exec, xargs, env/sudo/timeout and
//     other wrappers, build tools, a path to a script, a function defined in
//     the line, a command word with any expansion — is impure.
//   - Every entry above is trusted by NAME, so the spellings of a name
//     rebinding that command_lookup.go recognises are impure too (#5092): a
//     command word with a slash outside /bin and /usr/bin, `hash` with
//     anything but -r, and an assignment to PATH, zsh's path, the hash table
//     or zsh's function and alias tables, including through read/unset or a
//     nameref. That list is known to be incomplete (see its doc comment).
//
// A write into a git hooks directory (`.git/hooks/`, `.husky/`) is impure
// too: git runs those on commit, so writing one and committing executes it.
// So is a write into a shell/session startup file or an autorun cron/profile
// path (isAutoRunPath, #4039) — a shell sources `~/.zshenv` on every
// invocation with no execute statement in the command line at all, the same
// "deferred execution, no pipe, no explicit run" shape #3797/#3800/#3814/
// #3976 each closed for a synchronous channel. Unparseable input is impure
// (no exemption), the same fail-closed posture as the rest of the
// attribution code.
//
// #5437 (adversarial review of a heredoc_body rule, Gary's "redesign" call
// 2026-12-18): a file git or gh reads as config is a deferred-exec target
// too (core.fsmonitor runs on `git status`; isGitConfigPath), case folded and
// dequoted; a writer on the pure list that names a target or its directory
// voids the line (cp, mv, ln, sort -o, curl -o, cd …; callNamesDeferredTarget);
// a file named `config` written beside a git or gh call does; so does the
// environment git and gh read (any GIT_*, GH_*, HOME, XDG_CONFIG_HOME,
// SSH_ASKPASS), clone/init/fetch/push options that name a program or a
// config, sort --compress-program, gawk -E/-l/-i, curl -K and wget -e/
// --use-askpass, a command word that is not one plain literal, and a lookup
// parameter written by a loop, arithmetic, `[[ -eq ]]`, `set -A`/`-k` or
// `wait -p` (lineWritesParamOutsideAssignment). Each only removes exemptions.
// Still open by construction: names and paths computed at run time, a reader
// or config planted by an earlier call, and an include or core.hooksPath that
// an existing config already points at a writable place.
//
// #5460 (the #5437 review's pass 2): a hook path is read cleaned as well as
// as written (`.git/./hooks/x`), `<dir>/hooks/<githooks(5) name>` is a hook
// in any git directory (a bare repository, `--git-dir=`), and a value bound
// from a file or stdin on a line that evaluates arithmetic on a parameter
// voids the line (lineEvaluatesReadBackArithmetic).
//
// # The one exception (#4988, Gary 2026-11-19)
//
// A git/gh message slot keeps is_doc_text on an impure line that
// MessageSlotsSurviveImpureLine admits: a list of the slot, git reads,
// navigation and plain commands (bare names, plain words, no shell or
// interpreter, nothing piped into them, no `.git` word, no assignment, no
// file redirect). Only the slot statements are excused there; every other
// inertness label is still withdrawn. That predicate is its own closed list,
// of the same-line ways a stored message can reach an executor, so it does
// not reopen the per-channel withdrawal this gate replaced. See its doc
// comment for the clauses and the two-call residual.
//
// interpHeredocExecFree receives the actual program text. Optional legacy
// checks are additional AND requirements on the historical source range,
// whose end can include the closing delimiter at EOF. This lets a caller
// tighten its parser without widening decisions previously rejected because
// of that range. Analyzer supplies its frozen-semantics execution-call check.
func CommandLineIsPure(command string, interpHeredocExecFree func(lang, body string) bool, legacyExecFree ...func(lang, body string) bool) bool {
	if strings.TrimSpace(command) == "" {
		return true
	}
	src := ifsNormalized(command)
	file := parseBashFile(src)
	if file == nil {
		return false
	}
	// #5092: the list below trusts commands by name, so a line that changes
	// what a name resolves to (PATH, the hash table, zsh's tables) vouches
	// for nothing. See command_lookup.go for the spellings recognised.
	if lineRebindsCommandLookup(file) {
		return false
	}
	// #5460: a value read back from a file or stdin, then evaluated as
	// arithmetic, runs the array subscripts in it (bash).
	if lineEvaluatesReadBackArithmetic(file) {
		return false
	}
	// Git's editor environment, and the programs gh starts, can be selected
	// in another statement. Treat assignments anywhere in the line
	// conservatively, without flow analysis.
	var env lineEnv
	syntax.Walk(file, func(node syntax.Node) bool {
		if a, ok := node.(*syntax.Assign); ok {
			name := ""
			if a.Name != nil && !a.Naked {
				name = a.Name.Value
			} else if a.Naked && a.Value != nil {
				// export 'GIT_EDITOR=sh' is a naked declaration argument.
				if value, ok := literalWordValue(a.Value); ok && strings.Contains(value, "=") {
					name, _, _ = strings.Cut(value, "=")
				}
			}
			switch name {
			case "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "VISUAL", "EDITOR":
				env.gitEditor = true
			case "GH_BROWSER", "BROWSER", "GH_EDITOR", "GH_PAGER", "PAGER":
				// #5442: gh runs $GH_BROWSER/$BROWSER <url> for browse and
				// every --web, with or without a TTY (executed with git 2.54
				// era gh). The editor and pager names are listed for symmetry.
				env.ghProgram = true
			default:
				if gitEnvParam(name) {
					env.gitConfig = true
				}
				if ghEnvParam(name) {
					env.ghProgram = true
				}
			}
		}
		return true
	})
	// #5437: the same names written by a loop, arithmetic, read and friends.
	if lineWritesParamOutsideAssignment(file, func(n string) bool { return editorParams[n] }) {
		env.gitEditor = true
	}
	if lineWritesParamOutsideAssignment(file, gitEnvParam) {
		env.gitConfig = true
	}
	if lineWritesParamOutsideAssignment(file, ghEnvParam) {
		env.ghProgram = true
	}
	pure := true
	runsGit, writesConfigName := false, false
	syntax.Walk(file, func(node syntax.Node) bool {
		if !pure {
			return false
		}
		switch n := node.(type) {
		case *syntax.FuncDecl, *syntax.CoprocClause:
			// A function defined in the line is a new command name nothing
			// here can vouch for; a coprocess runs asynchronously.
			pure = false
			return false
		case *syntax.Stmt:
			if stmtWritesDeferredExecTarget(n) {
				pure = false
				return false
			}
			if stmtRedirectsToConfigName(n) {
				writesConfigName = true
			}
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				if !callIsPure(src, n, call, env, interpHeredocExecFree, legacyExecFree...) {
					pure = false
					return false
				}
				words := callWordsDequoted(call)
				if callNamesDeferredTarget(call, words) {
					pure = false
					return false
				}
				switch name := path.Base(NormalizeExecName(words[0])); {
				case name == "git" || name == "gh":
					runsGit = true
				case fileWriters[name] && argsNameConfigFile(words[1:]):
					writesConfigName = true
				}
			}
		}
		return true
	})
	// #5437: a file named `config` written on a line that runs git or gh may
	// be the repository's config (`cd .git`, `--git-dir`, a bare repository).
	if pure && runsGit && writesConfigName {
		return false
	}
	return pure
}

var pureCommands = map[string]bool{
	// text in, text out
	"cat": true, "tee": true, "echo": true, "printf": true, "head": true, "tail": true,
	"wc": true, "sort": true, "uniq": true, "cut": true, "tr": true, "paste": true,
	"column": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "diff": true,
	"cmp": true, "comm": true, "jq": true, "base64": true, "xxd": true, "od": true,
	"hexdump": true, "shasum": true, "sha256sum": true, "md5": true, "md5sum": true,
	"cksum": true, "fold": true, "fmt": true, "nl": true, "rev": true, "tac": true,
	"expand": true, "unexpand": true, "strings": true,
	// filesystem, no execution
	"cd": true, "pwd": true, "pushd": true, "popd": true, "mkdir": true, "rmdir": true,
	"rm": true, "cp": true, "mv": true, "ln": true, "ls": true, "touch": true,
	"chmod": true, "stat": true, "file": true, "du": true, "df": true, "realpath": true,
	"readlink": true, "basename": true, "dirname": true, "mktemp": true, "tree": true,
	// shell builtins that never run text
	"true": true, "false": true, ":": true, "test": true, "[": true, "exit": true,
	"return": true, "set": true, "unset": true, "shift": true, "wait": true,
	"read": true, "mapfile": true, "readarray": true, "export": true, "local": true,
	"declare": true, "typeset": true, "readonly": true, "type": true, "which": true,
	"hash": true, "printenv": true,
	// time, identity and transport: they report or fetch data, never run it
	"date": true, "sleep": true, "curl": true, "wget": true, "whoami": true, "id": true,
	"hostname": true, "uname": true, "nproc": true, "arch": true, "groups": true,
}

var gitPureSubcommands = map[string]bool{
	"add": true, "commit": true, "status": true, "log": true, "diff": true, "show": true,
	"branch": true, "checkout": true, "switch": true, "restore": true, "reset": true,
	"fetch": true, "pull": true, "push": true, "rev-parse": true, "rev-list": true,
	"stash": true, "rm": true, "mv": true, "tag": true, "remote": true, "worktree": true,
	"merge-base": true, "ls-files": true, "ls-remote": true, "grep": true, "blame": true,
	"cherry-pick": true, "merge": true, "rebase": true, "describe": true, "shortlog": true,
	"clone": true, "init": true, "apply": true, "format-patch": true, "cat-file": true,
}

var ghPureSubcommands = map[string]bool{
	"issue": true, "pr": true, "api": true, "run": true, "repo": true, "release": true,
	"search": true, "label": true, "workflow": true, "auth": true, "browse": true,
	"gist": true, "status": true, "project": true, "secret": true, "variable": true,
}

var codeInterpreters = map[string]string{
	"python": "python", "python2": "python2", "python3": "python3",
	"node": "node", "ruby": "ruby", "perl": "perl",
}

var (
	// sed's `e` command at a command position, after an optional address.
	sedECmdRe = regexp.MustCompile(`(^|[;\n{}])\s*(\d+|\$|/(\\.|[^/\\])*/)?(\s*,\s*(\d+|\$|/(\\.|[^/\\])*/))?\s*!?\s*e(\s|;|$)`)
	// A `/`-delimited substitute command; group 3 is its flag set.
	sedSlashSubstRe = regexp.MustCompile(`s/(\\.|[^/\\\n])*/(\\.|[^/\\\n])*/([a-zA-Z0-9]*)`)
	// An s command with any other delimiter (`s|a|b|e`): Go's regexp has no
	// backreferences to find its flag set, so it is treated as impure.
	sedOtherDelimRe = regexp.MustCompile(`(^|[;\n{}]\s*)s[^/\sa-zA-Z0-9\\]`)
	// awk's system(), a pipe to or from a command, and a coprocess.
	awkExecRe = regexp.MustCompile(`\bsystem\s*\(|\|\s*getline|\|&|print[f]?\b[^;{}]*\|\s*"`)
)

// sedScripts returns sed's script arguments: every -e/--expression value, or
// the first operand when there is none. ok=false for -f (the script is a file
// this cannot read).
func sedScripts(args []string) (scripts []string, ok bool) {
	explicit := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w == "-f" || strings.HasPrefix(w, "--file"):
			return nil, false
		case w == "-e" || w == "--expression":
			explicit = true
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1])
				i++
			}
		case strings.HasPrefix(w, "--expression="):
			explicit = true
			scripts = append(scripts, strings.TrimPrefix(w, "--expression="))
		}
	}
	if !explicit {
		for _, w := range args {
			if !strings.HasPrefix(w, "-") {
				return []string{w}, true
			}
		}
	}
	return scripts, true
}

func sedScriptExecutes(script string) bool {
	if sedECmdRe.MatchString(script) || sedOtherDelimRe.MatchString(script) {
		return true
	}
	for _, m := range sedSlashSubstRe.FindAllStringSubmatch(script, -1) {
		if strings.ContainsRune(m[3], 'e') {
			return true
		}
	}
	return false
}

// lineEnv is what the line's assignments, anywhere in it, select for the
// programs a pure-listed command starts.
type lineEnv struct {
	gitEditor bool // GIT_EDITOR, GIT_SEQUENCE_EDITOR, VISUAL, EDITOR
	ghProgram bool // GH_BROWSER, BROWSER, GH_EDITOR, GH_PAGER, PAGER (#5442); any GH_* (#5437)
	gitConfig bool // any GIT_*, SSH_ASKPASS, HOME, XDG_CONFIG_HOME (#5437)
}

var editorParams = map[string]bool{"GIT_EDITOR": true, "GIT_SEQUENCE_EDITOR": true, "VISUAL": true, "EDITOR": true}

// gitEnvParam: the environment git reads to find its configuration or a
// program to run. git(1) lists dozens of GIT_* variables, several of which
// name a config file (GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM, GIT_CONFIG), set
// config inline (GIT_CONFIG_COUNT/KEY_n/VALUE_n, GIT_CONFIG_PARAMETERS), move
// the repository and so its config (GIT_DIR, GIT_COMMON_DIR) or name a
// program (GIT_EXTERNAL_DIFF, GIT_SSH_COMMAND, GIT_ASKPASS, GIT_PAGER,
// GIT_EXEC_PATH, GIT_TEMPLATE_DIR, GIT_PROXY_COMMAND). The prefix is git's to
// grow, so the whole prefix counts (#5437). HOME and XDG_CONFIG_HOME move
// ~/.gitconfig and $XDG_CONFIG_HOME/git/config; SSH_ASKPASS is run for a
// credential prompt without a TTY. gh runs git, so these void gh too.
func gitEnvParam(name string) bool {
	return strings.HasPrefix(name, "GIT_") || name == "SSH_ASKPASS" || name == "HOME" || name == "XDG_CONFIG_HOME"
}

// ghEnvParam: gh reads GH_CONFIG_DIR (its config.yml names the browser,
// editor and pager it starts) and its other GH_* variables (#5437).
func ghEnvParam(name string) bool {
	return strings.HasPrefix(name, "GH_")
}

// optionPrefixOf reports whether w is a long option that getopt_long would
// read as long: an unambiguous prefix of it at least minLen bytes long,
// with or without an attached `=value`.
func optionPrefixOf(w, long string, minLen int) bool {
	flag, _, _ := strings.Cut(w, "=")
	return strings.HasPrefix(flag, "--") && len(flag) >= minLen && strings.HasPrefix(long, flag)
}

// shortOptionHas: a single-dash option word (bundled, or with its value
// attached) that carries the letter. A value that happens to contain it is
// a harmless false positive: impure only withdraws an exemption.
func shortOptionHas(w string, letters string) bool {
	return len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.ContainsAny(w[1:], letters)
}

// pureListedRunsProgram: an option of a pure-listed text or transport tool
// that runs a program or reads instructions from a file (#5437; the #5104
// pass-1 list named sort --compress-program).
//
//   - sort --compress-program=PROG runs PROG on its temporary files.
//   - gawk -E/--exec FILE is the program; -l/--load loads a shared library;
//     -i/--include sources another awk file (-f is checked by the caller).
//   - curl -K/--config FILE reads options (an output path, a file:// URL);
//     curl takes no abbreviated long options.
//   - wget -e/--execute runs wgetrc commands, --config reads a wgetrc, and
//     --use-askpass runs a program.
func pureListedRunsProgram(name string, args []string) bool {
	for _, w := range args {
		if w == "--" {
			return false
		}
		switch name {
		case "sort":
			if optionPrefixOf(w, "--compress-program", 4) {
				return true
			}
		case "awk", "gawk", "mawk", "nawk":
			if shortOptionHas(w, "Eli") || optionPrefixOf(w, "--exec", 4) || optionPrefixOf(w, "--load", 4) ||
				optionPrefixOf(w, "--include", 4) || optionPrefixOf(w, "--file", 4) {
				return true
			}
		case "curl":
			if shortOptionHas(w, "K") || w == "--config" || strings.HasPrefix(w, "--config=") {
				return true
			}
		case "wget":
			if shortOptionHas(w, "e") || optionPrefixOf(w, "--execute", 5) || optionPrefixOf(w, "--config", 6) ||
				optionPrefixOf(w, "--use-askpass", 7) {
				return true
			}
		}
	}
	return false
}

// gitSubcommandRunsProgram: subcommand options git's pure list did not
// check that name a program, a config source or a template of hooks
// (#5437; git-clone(1), git-fetch(1), git-push(1), git-init(1)).
//
//   - clone -c/--config sets config in the new repository (core.fsmonitor,
//     core.hooksPath) before its checkout runs;
//   - clone and init --template copy hooks from a directory the line names;
//   - clone -u/--upload-pack, fetch/pull/ls-remote --upload-pack and push
//     --receive-pack/--exec run that program for a local remote.
func gitSubcommandRunsProgram(sub string, args []string) bool {
	switch sub {
	case "clone":
		return gitOptionRuns(args, "--config", 5, 'c') || gitOptionRuns(args, "--template", 4, 0) ||
			gitOptionRuns(args, "--upload-pack", 5, 'u')
	case "init":
		return gitOptionRuns(args, "--template", 4, 0)
	case "fetch", "pull":
		return gitOptionRuns(args, "--upload-pack", 5, 0)
	case "ls-remote":
		return gitOptionRuns(args, "--upload-pack", 5, 'u')
	case "push":
		return gitOptionRuns(args, "--receive-pack", 6, 0) || gitOptionRuns(args, "--exec", 4, 0)
	}
	return false
}

// rgRunsProgram: ripgrep's --pre runs COMMAND with each searched file as its
// argument, and --hostname-bin runs a program for hyperlinks (#5442; both
// executed with ripgrep 15.2). --pre-glob names files, not a program.
func rgRunsProgram(args []string) bool {
	for _, w := range args {
		if w == "--" {
			return false
		}
		flag, _, _ := strings.Cut(w, "=")
		if flag == "--pre" || flag == "--hostname-bin" {
			return true
		}
	}
	return false
}

// gitOptionRuns: a git subcommand option that names a command to run.
// gitcli(7): a long option may be abbreviated to a unique prefix, so any
// prefix of long from minLen characters counts; short options may be bundled
// and take their value attached, so any short-option word carrying the letter
// counts (a value that happens to contain it is a harmless false positive:
// impure only withdraws an exclusion). Options end at "--".
func gitOptionRuns(args []string, long string, minLen int, short byte) bool {
	for _, w := range args {
		if w == "--" {
			return false
		}
		if strings.HasPrefix(w, "--") {
			flag, _, _ := strings.Cut(w, "=")
			if len(flag) >= minLen && strings.HasPrefix(long, flag) {
				return true
			}
			continue
		}
		if len(w) > 1 && w[0] == '-' && strings.IndexByte(w[1:], short) >= 0 {
			return true
		}
	}
	return false
}

func callIsPure(src string, stmt *syntax.Stmt, call *syntax.CallExpr, env lineEnv, interpHeredocExecFree func(lang, body string) bool, legacyExecFree ...func(lang, body string) bool) bool {
	if !wordIsStatic(call.Args[0]) {
		return false // `$x`, `$(…)`, `` `…` ``: the program is whatever the expansion says
	}
	if !commandWordIsPlain(call.Args[0]) {
		return false // #5437: `"\/bin/cat"`, `'=/bin/cat'`, `\cat` name a file or a lookup this cannot follow
	}
	// Dequoted: a sed/awk script, a git subcommand or a find predicate is
	// judged by the value the program receives, not its quoted spelling.
	words := callWordsDequoted(call)
	exe := NormalizeExecName(words[0])
	if commandWordNamesUntrustedFile(exe) {
		return false // #5092: `/tmp/e/cat` is whatever that file is, not cat
	}
	name := path.Base(exe)
	args := words[1:]
	if pureCommands[name] {
		switch name {
		case "hash":
			if !pureHashCall(args) {
				return false // #5092: `hash -p /bin/sh cat`, zsh `hash cat=/bin/sh`
			}
		case "read", "mapfile", "readarray", "unset":
			if bindsLookupParam(args) {
				return false // #5092: `read -r PATH <<< /tmp/e`, `unset PATH`
			}
		case "rg":
			if rgRunsProgram(args) {
				return false // #5442: `rg --pre sh . notes.md` runs notes.md
			}
		case "sort", "curl", "wget":
			if pureListedRunsProgram(name, args) {
				return false // #5437: sort --compress-program, curl -K, wget -e
			}
		}
		if name == "tee" {
			for _, w := range args {
				if isDeferredExecTarget(w) {
					return false
				}
			}
		}
		// printf -v is impure: evaluating a destination's array subscript
		// can run command substitutions, even in a single-quoted word.
		if name == "printf" {
			for _, w := range args {
				if strings.HasPrefix(w, "-v") {
					return false
				}
			}
		}
		return true
	}
	switch name {
	case "command":
		// `command -v x` is a lookup; `command x` runs x.
		return len(args) > 0 && (args[0] == "-v" || args[0] == "-V")
	case "git":
		// -e/--edit on message-editing subcommands is impure: an editor can
		// execute the message (gitcli(7): bundles and unique prefixes count).
		// Conservatively, any same-line editor assignment makes git impure too.
		if env.gitEditor || env.gitConfig {
			return false // #5437: GIT_* names a config file, inline config or a program
		}
		sub := ""
		for i := 0; i < len(args); i++ {
			w := args[i]
			if w == "-c" || strings.HasPrefix(w, "-c") && len(w) > 2 && !strings.HasPrefix(w, "--") {
				return false // an inline config can point an alias or pager at a shell
			}
			if strings.HasPrefix(w, "--exec-path") || strings.HasPrefix(w, "--config-env") {
				return false
			}
			if w == "-C" || w == "--git-dir" || w == "--work-tree" || w == "--namespace" {
				i++
				continue
			}
			if strings.HasPrefix(w, "-") {
				continue
			}
			sub = w
			args = args[i+1:]
			break
		}
		switch sub {
		case "commit", "tag", "merge", "cherry-pick":
			// Stop short-option bundles at an attached value, so -mtext is
			// data while -aemtext requests editing. S/u take optional values.
			valueFlags, optionalFlags := "mFS", "S"
			switch sub {
			case "commit":
				valueFlags += "Cctu"
				optionalFlags += "u"
			case "tag":
				valueFlags += "un"
				optionalFlags += "n"
			case "merge":
				valueFlags += "sX"
			case "cherry-pick":
				valueFlags += "X"
			}
			for i := 0; i < len(args); i++ {
				w := args[i]
				if w == "--" {
					break
				}
				if strings.HasPrefix(w, "--") {
					flag, _, attached := strings.Cut(w, "=")
					if len(flag) > 2 && strings.HasPrefix("--edit", flag) {
						return false
					}
					if !attached && len(flag) > 2 && (strings.HasPrefix("--message", flag) || strings.HasPrefix("--file", flag)) {
						i++
					}
					continue
				}
				if !strings.HasPrefix(w, "-") {
					continue
				}
				for j := 1; j < len(w); j++ {
					if w[j] == 'e' {
						return false
					}
					if strings.ContainsRune(valueFlags, rune(w[j])) {
						if j == len(w)-1 && !strings.ContainsRune(optionalFlags, rune(w[j])) {
							i++
						}
						break
					}
				}
			}
		}
		// #5442: options that name a command to run (both executed with git
		// 2.54, no TTY). `rebase -x <cmd>` runs it after each commit;
		// `grep -O<pager>` runs the pager with the matching file names.
		// "--ex" and "--op" are the shortest unique prefixes.
		switch sub {
		case "rebase":
			if gitOptionRuns(args, "--exec", 4, 'x') {
				return false
			}
		case "grep":
			if gitOptionRuns(args, "--open-files-in-pager", 4, 'O') {
				return false
			}
		}
		if gitSubcommandRunsProgram(sub, args) {
			return false
		}
		return gitPureSubcommands[sub]
	case "gh":
		// #5442: gh starts the browser, editor or pager the line selects.
		if env.ghProgram || env.gitEditor || env.gitConfig {
			return false
		}
		return len(args) > 0 && ghPureSubcommands[args[0]]
	case "find":
		for _, w := range args {
			switch w {
			case "-exec", "-execdir", "-ok", "-okdir":
				return false
			}
		}
		return true
	case "sed", "gsed":
		scripts, ok := sedScripts(args)
		if !ok {
			return false
		}
		for _, sc := range scripts {
			if sedScriptExecutes(sc) {
				return false
			}
		}
		return true
	case "awk", "gawk", "mawk", "nawk":
		if pureListedRunsProgram(name, args) {
			return false // #5437: gawk -E/--exec, -l/--load, -i/--include, --file
		}
		for _, w := range args {
			if w == "-f" || awkExecRe.MatchString(w) {
				return false
			}
		}
		return true
	}
	if lang, ok := codeInterpreters[name]; ok && interpHeredocExecFree != nil {
		return interpreterHeredocIsPure(src, stmt, lang, args, interpHeredocExecFree, legacyExecFree...)
	}
	return false
}

// interpreterHeredocIsPure: `python3 - <<'PY' … PY` (optionally with plain
// argv operands after the `-`) whose quoted body the exec-free analysis
// accepts. Any inline-program flag, a script operand, or more than one
// heredoc is impure.
func interpreterHeredocIsPure(src string, stmt *syntax.Stmt, lang string, args []string, execFree func(lang, body string) bool, legacyExecFree ...func(lang, body string) bool) bool {
	if len(args) > 0 && args[0] != "-" {
		return false // a script path or an option: the program is not the heredoc
	}
	var body, legacyBody string
	heredocs := 0
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			heredocs++
			// An unquoted delimiter expands $(…) and $x inside the body; a body
			// with no expansion in it is the same program either way.
			if r.Hdoc == nil || !wordIsStatic(r.Word) || (!heredocDelimiterQuoted(r.Word) && !wordIsStatic(r.Hdoc)) {
				return false
			}
			from, to := int(r.Hdoc.Pos().Offset()), int(r.Hdoc.End().Offset())
			if from < 0 || to > len(src) || from > to {
				return false
			}
			legacyBody = src[from:to]
			// Hdoc.End can include the closing delimiter when it ends at EOF.
			// Lit.Value is the actual program text; never parse the delimiter
			// as interpreter code. Purity already requires a static body.
			var actual strings.Builder
			for _, part := range r.Hdoc.Parts {
				lit, ok := part.(*syntax.Lit)
				if !ok {
					return false
				}
				actual.WriteString(lit.Value)
			}
			body = actual.String()
		case syntax.WordHdoc:
			return false
		}
	}
	if heredocs != 1 || !execFree(lang, body) {
		return false
	}
	for _, check := range legacyExecFree {
		if check == nil || !check(lang, legacyBody) {
			return false
		}
	}
	return true
}

func heredocDelimiterQuoted(w *syntax.Word) bool {
	for _, p := range w.Parts {
		switch p.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		}
	}
	return false
}

// wordIsStatic reports whether w is literal text: no parameter, command,
// process or arithmetic expansion anywhere in it.
func wordIsStatic(w *syntax.Word) bool {
	static := true
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp, *syntax.ExtGlob:
			static = false
		}
		return static
	})
	return static
}

func stmtWritesDeferredExecTarget(stmt *syntax.Stmt) bool {
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut, syntax.DplOut:
			if r.Word == nil {
				continue
			}
			// As written and with quotes removed (#5437): `> ".git/config"`.
			raw := WordToString(r.Word)
			if isDeferredExecTarget(raw) || isDeferredExecTarget(payloadValue(raw)) {
				return true
			}
		}
	}
	return false
}

// isDeferredExecTarget reports whether p is a path a later, unrelated event
// — a commit, a new shell, a login, a cron tick, a `git status` — runs, or
// reads as instructions to run something, without the command line itself
// containing an execute statement. Case is folded too: APFS and NTFS map
// `.GIT/Hooks/` onto `.git/hooks/` (#5437).
func isDeferredExecTarget(p string) bool {
	return deferredExecTargetFolded(p) || deferredExecTargetFolded(strings.ToLower(p))
}

func deferredExecTargetFolded(p string) bool {
	return isHookPath(p) || isAutoRunPath(p) || isGitConfigPath(p)
}

// isGitConfigPath (#5437): a file git, or gh, reads as configuration, and
// configuration names programs git runs on its own: core.fsmonitor runs on
// `git status`/`diff`/`commit`, core.hooksPath moves the hooks, core.pager,
// diff.external, a filter driver, credential.helper and core.sshCommand run
// on ordinary subcommands, and include.path pulls in any other file. The
// #5437 review executed a heredoc that wrote `[core] fsmonitor = <cmd>` into
// `.git/config` and then `git status` (git 2.54).
//
// The files are git-config(1) FILES plus the ways to point git elsewhere:
//
//   - $GIT_DIR/config and config.worktree: any path with a `.git` segment,
//     or a bare repository's `<name>.git/config`, and a submodule's or a
//     worktree's (`.git/modules/m/config`, `.git/worktrees/w/config.worktree`);
//   - ~/.gitconfig and $(prefix)/etc/gitconfig: the basenames `.gitconfig`
//     and `gitconfig`;
//   - $XDG_CONFIG_HOME/git/config (~/.config/git/config): `git/config`;
//   - a `.git` FILE (`gitdir: <path>`), which moves the repository and its
//     config;
//   - gh's `gh/config.yml`, whose browser, editor and pager keys gh runs.
//
// The environment that names a config file (GIT_CONFIG_GLOBAL, GIT_DIR, …)
// is gitEnvParam's; a file named plain `config` written beside a git call is
// CommandLineIsPure's (`cd .git`, `--git-dir`).
func isGitConfigPath(p string) bool {
	p = path.Clean(p)
	base, dir := path.Base(p), path.Dir(p)
	switch base {
	case ".gitconfig", "gitconfig", ".git":
		return true
	case "config.yml":
		return path.Base(dir) == "gh"
	case "config", "config.worktree":
		if path.Base(dir) == "git" {
			return true
		}
		for _, seg := range strings.Split(dir, "/") {
			if strings.HasSuffix(seg, ".git") {
				return true
			}
		}
	}
	return false
}

// isDeferredExecDir: a directory whose files isDeferredExecTarget names
// (`.git`, `.git/hooks`, `.husky`, `~/.config/git`, `/etc/cron.d`, …). A
// command that names one can write into it by a name this does not see:
// `cp pre-commit .git/hooks`, `cd .git && cat >> config`.
func isDeferredExecDir(p string) bool {
	p = strings.TrimRight(p, "/")
	if p == "" || p == "." || p == "~" {
		return false
	}
	return isDeferredExecTarget(p+"/x") || isDeferredExecTarget(p+"/config") || isDeferredExecTarget(p+"/config.yml")
}

// callNamesDeferredTarget (#5437): a command that can write a file named by
// one of its words voids the line when such a word names a deferred-
// execution target, or the directory one lives in. Before this only a
// redirect and `tee` were read, but the pure list has more writers: cp, mv
// and ln (a link is a write through its name), touch, mkdir, uniq's and
// xxd's output operand, sort -o, base64 -o, tree -o, curl and wget (-o,
// --output-dir, -O, -P), find -fprint, sed -i and its w command, awk's
// print >, git and gh (clone into a directory, --output), and cd/pushd,
// which make a later relative write land in the directory. A word's value
// after `=` and after a short option letter is read too (`--output=x`,
// `-ox`). For cp, mv and ln a target directory joined with each other
// operand's name is a write (`cp .zshrc ~`). A sed or awk program is
// searched as text. Commands that only read (cat, grep, rg, ls, find
// without -fprint) are not checked: reading a hook runs nothing, and
// `grep --exclude-dir=.git` is everyday traffic.
func callNamesDeferredTarget(call *syntax.CallExpr, words []string) bool {
	if len(words) < 2 {
		return false
	}
	name := path.Base(NormalizeExecName(words[0]))
	args := words[1:]
	raws := make([]string, len(args))
	for i, a := range call.Args[1:] {
		raws[i] = WordToString(a)
	}
	prose := name == "git" || name == "gh"
	check := func(ws []string) bool {
		for _, w := range ws {
			if looksLikeRemote(w) || (prose && strings.ContainsAny(w, " \t\n")) {
				continue // a URL, or a git/gh message or title, not a local path
			}
			for _, c := range optionValueForms(w) {
				if isDeferredExecTarget(c) || isDeferredExecDir(c) {
					return true
				}
			}
		}
		return false
	}
	switch name {
	case "tee", "cp", "mv", "ln", "touch", "mkdir", "cd", "pushd", "uniq", "xxd", "sort", "base64",
		"tree", "curl", "wget", "git", "gh":
		if check(raws) || check(args) {
			return true
		}
	case "find":
		var outs []string
		for i, w := range args {
			switch w {
			case "-fprint", "-fprint0", "-fprintf", "-fls":
				if i+1 < len(args) {
					outs = append(outs, args[i+1])
				}
			}
		}
		if check(outs) {
			return true
		}
	case "sed", "gsed", "awk", "gawk", "mawk", "nawk":
		inPlace := false
		for _, w := range args {
			if scriptNamesDeferredTarget(w) {
				return true
			}
			if shortOptionHas(w, "i") || optionPrefixOf(w, "--in-place", 4) {
				inPlace = true
			}
		}
		if inPlace && (check(raws) || check(args)) {
			return true
		}
	}
	switch name {
	case "cp", "mv", "ln":
		for _, dst := range args {
			for _, src := range args {
				if src != dst && !strings.HasPrefix(src, "-") && isDeferredExecTarget(path.Join(dst, path.Base(src))) {
					return true
				}
			}
		}
	}
	return false
}

// looksLikeRemote: a URL or an scp-style remote (`git@host:x/y.git`), whose
// `.git` suffix names a remote repository, not a directory on this machine.
func looksLikeRemote(w string) bool {
	if strings.Contains(w, "://") {
		return true
	}
	at, colon, slash := strings.IndexByte(w, '@'), strings.IndexByte(w, ':'), strings.IndexByte(w, '/')
	return at > 0 && colon > at && (slash < 0 || colon < slash)
}

func optionValueForms(w string) []string {
	forms := []string{w}
	if _, v, ok := strings.Cut(w, "="); ok && v != "" {
		forms = append(forms, v)
	}
	if len(w) > 2 && w[0] == '-' && w[1] != '-' {
		forms = append(forms, w[2:])
	}
	return forms
}

// deferredTextMarkers: the deferred targets as they appear inside program
// text (a sed `w` command, an awk redirect), where a word boundary is not a
// path boundary. Lower case; matched against the folded text.
var deferredTextMarkers = []string{
	".git/", ".gitconfig", "gitconfig", "git/config", ".husky/", "gh/config.yml",
	".zshenv", ".zshrc", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login",
	".profile", ".kshrc", ".cshrc", ".tcshrc", ".pam_environment", ".xprofile", ".xinitrc",
	"config.fish", "/etc/profile", "/etc/environment", "/etc/cron", "/var/spool/cron", "/etc/crontab",
}

func scriptNamesDeferredTarget(script string) bool {
	s := strings.ToLower(script)
	for _, m := range deferredTextMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// stmtRedirectsToConfigName / argsNameConfigFile: a file whose base name is
// `config` or `config.worktree`, written by a redirect or named by a
// non-git command (CommandLineIsPure pairs it with a git or gh call).
func stmtRedirectsToConfigName(stmt *syntax.Stmt) bool {
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut, syntax.DplOut:
			if r.Word != nil {
				raw := WordToString(r.Word)
				if isConfigName(raw) || isConfigName(payloadValue(raw)) {
					return true
				}
			}
		}
	}
	return false
}

// fileWriters are the pure-listed commands that can create or overwrite a
// file named by an operand or an option value (callNamesDeferredTarget's
// list without cd, pushd and mkdir, which create no file).
var fileWriters = map[string]bool{
	"tee": true, "cp": true, "mv": true, "ln": true, "touch": true, "uniq": true, "xxd": true,
	"sort": true, "base64": true, "tree": true, "curl": true, "wget": true,
	"sed": true, "gsed": true, "awk": true, "gawk": true, "mawk": true, "nawk": true,
}

func argsNameConfigFile(args []string) bool {
	for _, a := range args {
		for _, c := range optionValueForms(a) {
			if isConfigName(c) {
				return true
			}
		}
	}
	return false
}

func isConfigName(p string) bool {
	switch strings.ToLower(path.Base(path.Clean(p))) {
	case "config", "config.worktree":
		return true
	}
	return false
}

// IsDeferredExecTarget shares the purity gate's hook/startup/cron path list
// with interpreter file operations. Callers must resolve their own language's
// path expressions; an unresolved destination cannot establish inertness.
func IsDeferredExecTarget(p string) bool {
	return isDeferredExecTarget(path.Clean(p))
}

// isHookPath: a file git runs as a hook. Read as written and cleaned
// (#5460): `.git/./hooks/x`, `.git//hooks/x` and `.git/objects/../hooks/x`
// are the same file to the kernel, as isGitConfigPath already assumed.
// Keeping the as-written reading too means cleaning only adds matches.
//
// A git directory need not be named `.git` (a bare repository, `--git-dir=`,
// GIT_DIR), so `<dir>/hooks/<name>` is a hook when <name> is one githooks(5)
// lists (#5460). The names are a closed list; an unlisted file in a `hooks`
// directory (`src/hooks/useAuth.ts`) is not one.
func isHookPath(p string) bool {
	for _, q := range []string{p, path.Clean(p)} {
		if strings.Contains(q, ".git/hooks/") || strings.Contains(q, ".husky/") {
			return true
		}
	}
	p = path.Clean(p)
	return githookNames[path.Base(p)] && path.Base(path.Dir(p)) == "hooks"
}

// githookNames: every hook githooks(5) documents (`git help githooks`, git
// 2.54). git runs a hook only under one of these names.
var githookNames = map[string]bool{
	"applypatch-msg": true, "pre-applypatch": true, "post-applypatch": true,
	"pre-commit": true, "pre-merge-commit": true, "prepare-commit-msg": true,
	"commit-msg": true, "post-commit": true, "pre-rebase": true, "post-checkout": true,
	"post-merge": true, "pre-push": true, "pre-receive": true, "update": true,
	"proc-receive": true, "post-receive": true, "post-update": true,
	"reference-transaction": true, "push-to-checkout": true, "pre-auto-gc": true,
	"post-rewrite": true, "sendemail-validate": true, "fsmonitor-watchman": true,
	"p4-changelist": true, "p4-prepare-changelist": true, "p4-post-changelist": true,
	"p4-pre-submit": true, "post-index-change": true,
}

// autoRunBasenames are interactive-shell and session startup files a shell
// or session manager sources on its own — no pipe, no explicit `bash`/
// `source`, no execute statement anywhere in the writing command. Matched on
// path.Base so `~/.zshenv`, `$HOME/.zshenv` and a bare `.zshenv` (cwd ==
// $HOME) all match, and a same-family non-startup name like `.bashrc.bak`
// does not (#4039 — deliberately narrower than a substring match, unlike
// isHookPath, to keep this closed list from swallowing editor backups).
var autoRunBasenames = map[string]bool{
	".zshenv": true, ".zshrc": true, ".zprofile": true, ".zlogin": true,
	".bashrc": true, ".bash_profile": true, ".bash_login": true, ".profile": true,
	".kshrc": true, ".cshrc": true, ".tcshrc": true,
	".pam_environment": true, ".xprofile": true, ".xinitrc": true,
}

// isAutoRunPath extends isHookPath to shell/session startup files and the
// cron/profile.d autorun directories (#4039). Scope is deliberately limited
// to paths whose write-then-nothing-else already executes on a real system:
// systemd EnvironmentFile= and launchd plists are left out because writing
// one is a configuration change a service manager parses, not a shell
// sourcing the bytes as commands — a different mechanism, tracked as a
// residual rather than folded in here.
func isAutoRunPath(p string) bool {
	if autoRunBasenames[path.Base(p)] {
		return true
	}
	if strings.HasSuffix(p, "/.config/fish/config.fish") || p == ".config/fish/config.fish" {
		return true
	}
	if p == "/etc/profile" || p == "/etc/environment" {
		return true
	}
	for _, prefix := range []string{
		"/etc/profile.d/",
		"/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
		"/etc/cron.weekly/", "/etc/cron.monthly/",
		"/var/spool/cron/",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return p == "/etc/crontab"
}
