package shellparse

import (
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
)

// subcommandValueGlobalOptions are, per subcommand program (IsSubcommandTool),
// the global options that take their value as the NEXT word and that the
// program accepts BEFORE its subcommand (#5297, the generalisation of #4623).
// `kubectl -n prod delete namespace prod` reads as subcommand "prod" otherwise.
//
// Only options with a REQUIRED value are listed. A flag listed here by mistake
// would cut the real subcommand out of the reading as if it were a value, so a
// program whose documentation leaves an option's arity in doubt does not list
// it. `--opt=value` and attached short forms (`-nprod`) are one word and need
// no entry: the parser already files them as flags.
//
// Programs in IsSubcommandTool with no entry, and why:
//   - terraform, tofu: the only global option with a value is `-chdir=DIR`,
//     which must be written with `=` (terraform "Switching working directory
//     with -chdir"; `-chdir DIR` is an error), so it is one word.
//   - brew, service: no global option takes a value.
//   - security (macOS): its one global option with a value is `-p prompt`,
//     which starts interactive mode, where the commands are read from stdin
//     and not from the command line (security(1), macOS 27.2), so there is no
//     subcommand word behind it to lose.
//
// Options a program's documentation leaves in doubt are left out and named in
// its comment.
//
// Each list cites its source. Where the tool is installed on the development
// machine, every listed option was also run before a read-only subcommand
// (`kubectl OPT V version --client`, `docker OPT V context ls`,
// `npm OPT V prefix`, `pip3 OPT V list`, `gh OPT V pr list`) and the
// subcommand ran (#5297 lane notes).
var subcommandValueGlobalOptions = map[string]map[string]bool{
	// git(1) SYNOPSIS and git.c, unchanged from #4623.
	"git": gitValueGlobalOptions,

	// `kubectl options` (kubectl v1.36.1): every option there whose default is
	// not a boolean. Booleans left out: --disable-compression,
	// --insecure-skip-tls-verify, --match-server-version, --warnings-as-errors.
	"kubectl": optionSet(
		"--as", "--as-group", "--as-uid", "--as-user-extra", "--cache-dir",
		"--certificate-authority", "--client-certificate", "--client-key",
		"--cluster", "--context", "--kubeconfig", "--kuberc",
		"--log-flush-frequency", "-n", "--namespace", "--password", "--profile",
		"--profile-output", "--request-timeout", "-s", "--server",
		"--tls-server-name", "--token", "--user", "--username", "-v", "--v",
		"--vmodule",
	),

	// `docker --help`, "Global Options" (Docker 29.9.3). Left out: --cloud,
	// whose value is optional (`string[="default"]`), so it does not take the
	// next word; -D/--debug, --tls and --tlsverify are booleans.
	"docker": optionSet(
		"--config", "-c", "--context", "-H", "--host", "-l", "--log-level",
		"--tlscacert", "--tlscert", "--tlskey",
	),

	// helm.sh/docs/helm/helm, "Options" (the global flags): every flag with a
	// type. Booleans left out: --debug, --kube-insecure-skip-tls-verify.
	"helm": optionSet(
		"--burst-limit", "--color", "--colour", "--content-cache",
		"--kube-apiserver", "--kube-as-group", "--kube-as-user", "--kube-ca-file",
		"--kube-context", "--kube-tls-server-name", "--kube-token", "--kubeconfig",
		"-n", "--namespace", "--qps", "--registry-config", "--repository-cache",
		"--repository-config",
	),

	// docs.terragrunt.com/reference/cli/global-flags: the string-valued global
	// flags, placed before the command in the page's own example
	// (`terragrunt --profile-dir /tmp/profiles run --all -- plan`). Left out,
	// unsure: --no-tip and the --profile-cpu/-mem/-goroutine flags (arity not
	// clear from the page), and the pre-0.73 --terragrunt-* spellings.
	"terragrunt": optionSet(
		"--working-dir", "--log-level", "--log-format", "--log-custom-format",
		"--experiment", "--strict-control", "--profile-dir",
	),

	// pulumi.com/docs/iac/cli/commands/pulumi, "Options": every flag with a
	// type (pflag prints an optional value as `type[=default]`; none does).
	"pulumi": optionSet(
		"--color", "-C", "--cwd", "--memprofilerate", "--otel-traces",
		"--profiling", "--tracing", "-v", "--verbose",
	),

	// docs.aws.amazon.com/cdk/v2/guide/ref-cli-cmd.html, "Global options":
	// the <STRING> ones. Left out, unsure: the <ARRAY> options -c/--context
	// and -p/--plugin (a yargs array can take more than one following word).
	"cdk": optionSet(
		"-a", "--app", "--build", "--ca-bundle-path", "-o", "--output",
		"--profile", "--proxy", "-r", "--role-arn",
	),

	// docs.npmjs.com/cli/using-npm/config (string-typed configs, and the
	// shorthands -C = --prefix, -w = --workspace, -L = --location). npm reads
	// its config flags anywhere on the line. Only the common, path- or
	// name-valued ones are listed; npm has more string configs.
	"npm": optionSet(
		"--prefix", "-C", "--registry", "--userconfig", "--globalconfig",
		"--cache", "--loglevel", "-w", "--workspace", "--location", "-L",
	),

	// pnpm.io/pnpm-cli "Options" (-C/--dir, --workspace-packages, --env-file)
	// and pnpm.io/filtering (`pnpm --filter <selector> <command>`, -F).
	// -w is --workspace-root, a boolean, unlike npm's -w.
	"pnpm": optionSet(
		"-C", "--dir", "--workspace-packages", "--env-file", "--filter", "-F",
	),

	// classic.yarnpkg.com/en/docs/cli: `yarn --cwd <dir> <command>` and the
	// global flag `--mutex <type>`.
	"yarn": optionSet("--cwd", "--mutex"),

	// pip.pypa.io/en/stable/cli/pip, "General Options": every option with a
	// value placeholder. pip parses the general options before the command.
	"pip":  pipValueGlobalOptions,
	"pip3": pipValueGlobalOptions,

	// doc.rust-lang.org/cargo/commands/cargo.html: `cargo [+toolchain]
	// [OPTIONS] COMMAND`; --color, --config, -C and -Z take a value. Left out:
	// --explain CODE, which prints and exits instead of running the command.
	"cargo": optionSet("--color", "--config", "-C", "-Z"),

	// apt-get(8) OPTIONS: -t/--target-release/--default-release,
	// -a/--host-architecture, -c/--config-file, -o/--option,
	// -P/--build-profiles, --with-source. SYNOPSIS: options before the command.
	"apt-get": optionSet(
		"-t", "--target-release", "--default-release", "-a",
		"--host-architecture", "-c", "--config-file", "-o", "--option", "-P",
		"--build-profiles", "--with-source",
	),
	// apt(8) SYNOPSIS: `apt [-h] [-o=config_string] [-c=config_file]
	// [-t=target_release] [-a=architecture] {list | …}`, with apt-get(8)'s
	// long spellings.
	"apt": optionSet(
		"-o", "--option", "-c", "--config-file", "-t", "--target-release",
		"-a", "--host-architecture",
	),

	// systemctl(1) (freedesktop.org, latest), Options with a required value;
	// SYNOPSIS `systemctl [OPTIONS...] COMMAND [UNIT...]`. Left out, unsure:
	// -P (its arity is not in the man page's option list).
	"systemctl": optionSet(
		"-t", "--type", "--state", "-p", "--property", "--job-mode",
		"--check-inhibitors", "--kill-whom", "--kill-value", "--kill-subgroup",
		"-s", "--signal", "--what", "--message", "--root", "--image",
		"--image-policy", "--preset-mode", "-n", "--lines", "-o", "--output",
		"--timestamp", "--boot-loader-menu", "--boot-loader-entry",
		"--reboot-argument", "--kernel-cmdline", "--drop-in", "--when", "-H",
		"--host", "-M", "--machine", "-C", "--capsule", "--legend",
	),

	// go: cmd/go/main.go handleChdirFlag (Go 1.27.3) takes `-C dir` (or
	// `--C dir`) either right after the command path or first on the line,
	// before it: `go -C dir env GOROOT` runs `env` in dir. `go help build`
	// documents -C as "the first [flag] in the command line".
	"go": optionSet("-C", "--C"),

	// gh: -R/--repo, `gh pr --help` ("-R, --repo [HOST/]OWNER/REPO"); cobra
	// finds the subcommand past it (`gh -R cli/cli pr list` runs). gh's root
	// command has no other flag with a value.
	"gh": optionSet("-R", "--repo"),
}

var pipValueGlobalOptions = optionSet(
	"--python", "--log", "--keyring-provider", "--proxy", "--retries",
	"--timeout", "--exists-action", "--trusted-host", "--cert", "--client-cert",
	"--cache-dir", "--use-feature", "--use-deprecated", "--resume-retries",
)

func optionSet(opts ...string) map[string]bool {
	m := make(map[string]bool, len(opts))
	for _, o := range opts {
		m[o] = true
	}
	return m
}

// SubcommandGlobalOptionPrograms returns the programs that have a table entry,
// sorted. For tests and measurements.
func SubcommandGlobalOptionPrograms() []string {
	out := make([]string, 0, len(subcommandValueGlobalOptions))
	for p := range subcommandValueGlobalOptions {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// SubcommandGlobalOptions returns program's value-taking global options,
// sorted; nil for a program with no entry. For tests and measurements.
func SubcommandGlobalOptions(program string) []string {
	table := subcommandValueGlobalOptions[program]
	if table == nil {
		return nil
	}
	out := make([]string, 0, len(table))
	for o := range table {
		out = append(out, o)
	}
	sort.Strings(out)
	return out
}

// StripSubcommandGlobalOptions returns two readings of command, from one parse:
//
//   - all: every table program's value-taking global options (and their value
//     words) cut from the text, `kubectl -n prod delete ns x` becoming
//     `kubectl delete ns x`;
//   - gitOnly: git's alone, exactly StripGitGlobalOptions(command).
//
// Each is "" when it cuts nothing (or the text does not parse). The caller
// (policy.Engine.EvaluateQuotedFlags) evaluates gitOnly as #4623 always did and
// all as a further reading only when it differs, so the git reading main runs
// is kept byte for byte and a command with no git option pays one reading.
//
// Every other byte is kept as written: spans are cut from the original text,
// not re-printed.
func StripSubcommandGlobalOptions(command string) (all, gitOnly string) {
	wantGit := strings.Contains(command, "git")
	wantOthers := mayHaveSubcommandGlobalOption(command)
	if !wantGit && !wantOthers {
		return "", ""
	}
	spans, ok := globalOptionSpans(command, wantGit, wantOthers)
	if !ok || len(spans) == 0 {
		return "", ""
	}
	var gitSpans []globalOptionSpan
	for _, s := range spans {
		if s.git {
			gitSpans = append(gitSpans, s)
		}
	}
	gitOnly = cutGlobalOptionSpans(command, gitSpans)
	outer := outermostGlobalOptionSpans(spans)
	if len(gitSpans) == len(spans) && len(outer) == len(spans) {
		return gitOnly, gitOnly
	}
	return cutGlobalOptionSpans(command, outer), gitOnly
}

// outermostGlobalOptionSpans drops every span that lies inside another one
// (an option of a command substitution written in an outer option's value,
// `kubectl -n "$(kubectl -n x get ns -o name)" delete …`): cutting the outer
// span removes it, and cutting both with the original offsets garbles the
// text. #4623's cut keeps both, so gitOnly still does (its reading of that
// shape is `git t -n` for `git -C "$(git -C /a rev-parse …)" commit -n`), and
// such a command gets the combined reading as a second, correct one.
// Spans come from one syntax tree, so two spans are nested or disjoint.
func outermostGlobalOptionSpans(spans []globalOptionSpan) []globalOptionSpan {
	sorted := append([]globalOptionSpan(nil), spans...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].start < sorted[j].start })
	out := sorted[:0]
	lastEnd := -1
	for _, s := range sorted {
		if s.start < lastEnd {
			continue // inside the span kept before it
		}
		out = append(out, s)
		lastEnd = s.end
	}
	return out
}

// globalOptionSpan is the byte range of one global option and its value word,
// and whether it belongs to a git invocation.
type globalOptionSpan struct {
	start, end int
	git        bool
}

// globalOptionSpans parses command once and returns the span of every
// value-taking global option written before the subcommand of a table program:
// git's when wantGit, every other program's when wantOthers. ok is false when
// the text does not parse.
func globalOptionSpans(command string, wantGit, wantOthers bool) ([]globalOptionSpan, bool) {
	file, err := ParseText(command, syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	if err != nil {
		return nil, false
	}
	var spans []globalOptionSpan
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 3 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			words[i] = WordToString(w)
		}
		stripped, _, _ := stripExecWrappers(words)
		if len(stripped) < 3 {
			return true
		}
		// stripExecWrappers returns a suffix of its input.
		base := len(words) - len(stripped)
		prog := ProgramName(NormalizeExecName(stripped[0]))
		isGit := prog == "git"
		if isGit && !wantGit || !isGit && !wantOthers {
			return true
		}
		table := subcommandValueGlobalOptions[prog]
		if table == nil {
			return true
		}
		for i := 1; i < len(stripped); i++ {
			w := stripped[i]
			if !strings.HasPrefix(w, "-") && !strings.HasPrefix(pathnorm.StripShellQuotes(w), "-") {
				break // reached the subcommand
			}
			if !table[pathnorm.StripShellQuotes(w)] {
				continue // flag-only or --opt=value global
			}
			if i+1 >= len(stripped) {
				break
			}
			from := call.Args[base+i]
			to := call.Args[base+i+1]
			start, end := int(from.Pos().Offset()), int(to.End().Offset())
			if start < 0 || end > len(command) || start >= end {
				break
			}
			spans = append(spans, globalOptionSpan{start, end, isGit})
			i++ // skip the value word
		}
		return true
	})
	return spans, true
}

// cutGlobalOptionSpans removes each span, and the blanks after it, from
// command; "" when there is nothing to cut. The cut order and arithmetic are
// #4623's, so git's reading is unchanged.
func cutGlobalOptionSpans(command string, spans []globalOptionSpan) string {
	if len(spans) == 0 {
		return ""
	}
	sorted := append([]globalOptionSpan(nil), spans...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].start > sorted[j].start })
	out := command
	for _, s := range sorted {
		// Cut the option, its value and the whitespace after them.
		end := s.end
		for end < len(out) && (out[end] == ' ' || out[end] == '\t') {
			end++
		}
		out = out[:s.start] + out[end:]
	}
	return out
}

// mayHaveSubcommandGlobalOption is the byte-scan prefilter for the programs
// other than git: is there an option word (a `-`, possibly after an opening
// quote) whose previous word, read the way NormalizeExecName and ProgramName
// read a command word (quotes and backslashes dropped, a leading zsh `=`
// dropped, the directory dropped), names a program in the table? Only such a
// command can give globalOptionSpans a non-git span, since a cut starts at the
// word right after the program. git keeps #4623's own prefilter.
//
// A miss means the reading does not run, which is main's behaviour for that
// command: a coverage gap, never a lower decision. Known misses: a redirect
// written between the program and its first option (`kubectl 2>/dev/null -n
// x delete …`).
func mayHaveSubcommandGlobalOption(command string) bool {
	for i := 0; i < len(command); i++ {
		if command[i] != '-' {
			continue
		}
		j := i
		for j > 0 && (command[j-1] == '"' || command[j-1] == '\'') {
			j-- // the option word's opening quote
		}
		end, ok := skipBlanksBack(command, j)
		if !ok {
			continue
		}
		start := end
		for start > 0 && !globalOptionWordStop(command[start-1]) {
			start--
		}
		if start < end && programHasGlobalOptions(command[start:end]) {
			return true
		}
	}
	return false
}

// skipBlanksBack returns the index just after the word before position j,
// skipping spaces, tabs and backslash-newline continuations; ok is false when
// no blank precedes j.
func skipBlanksBack(s string, j int) (int, bool) {
	k := j
	for {
		switch {
		case k > 0 && (s[k-1] == ' ' || s[k-1] == '\t'):
			k--
		case k > 1 && s[k-1] == '\n' && s[k-2] == '\\':
			k -= 2
		default:
			return k, k < j
		}
	}
}

func globalOptionWordStop(c byte) bool {
	switch c {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>', '`', '{', '}':
		return true
	}
	return false
}

// programHasGlobalOptions reports whether word, read as a command word, names
// a program other than git in subcommandValueGlobalOptions.
func programHasGlobalOptions(word string) bool {
	if !strings.ContainsAny(word, `"'\=/`) {
		return word != "git" && subcommandValueGlobalOptions[word] != nil
	}
	var b strings.Builder
	for i := 0; i < len(word); i++ {
		switch c := word[i]; c {
		case '"', '\'', '\\':
		default:
			b.WriteByte(c)
		}
	}
	name := strings.TrimPrefix(b.String(), "=")
	if k := strings.LastIndexByte(name, '/'); k >= 0 {
		name = name[k+1:]
	}
	return name != "git" && subcommandValueGlobalOptions[name] != nil
}
