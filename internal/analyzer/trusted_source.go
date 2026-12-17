package analyzer

import (
	"net/netip"
	"sort"
	"strings"
)

// Trusted download source (#4317).
//
// The download-and-run rules BLOCK a downloader piped into an interpreter, or
// a downloaded file that is then run: the code comes from a host nobody has
// read it on. When that host is this machine, or one the operator has named
// as their own, the finding's reason is gone. On our own records the family
// was right on every real attack and wrong on one row, a pipe from the
// loopback address, and that one row kept it off the starter enforce list.
//
// So a finding of a rule in the family is lowered from BLOCK (or
// REQUIRE_APPROVAL) to AUDIT when the command is nothing but downloads from
// trusted hosts and the interpreters that run them. The rule stays on the
// record with a `downgraded` note that names the hosts.
//
// # What keeps it scoped
//
//   - Only the family's findings are touched, one by one, before the combiner
//     runs. Every other finding decides as it did.
//   - The family is closed: the pack rules that set audit_on_trusted_source
//     (each requires a downloader feeding an interpreter) and the two
//     built-in checks below. A rule about any pipe into a shell must not set
//     the key: its reason is not the download's host.
//   - Trusted is `localhost` or an IPv4 loopback literal, always, or an entry
//     of the operator's own network.trusted_hosts. It is not
//     network.allow_domains: a host the operator lets commands reach is not
//     a host whose code is theirs (github.com). It is not `*.localhost`
//     either: curl resolves those names to loopback itself, wget asks the
//     resolver.
//
// # The condition reads the command text, not a parse of it
//
// A narrowing that trusts a shell parser's reading fails open wherever the
// parser and a real shell disagree, and a family rule can fire on text that
// is not a segment of the parse at all (an xargs payload, text echoed into a
// shell). Both were found in review of the first version. So the condition
// is decided on the command's own bytes, in a subset so small that every
// shell reads it the same way (plainCommands):
//
//   - The whole command is letters, digits, spaces and `. _ / : = + , -`,
//     joined by `|`, `||`, `&&`, `;` or `&`. No quote, `$`, backquote,
//     backslash, glob, redirect, parenthesis, brace, `@`, `%`, `?`, `#`, `~`,
//     tab, newline or non-ASCII byte. With those gone there is no expansion,
//     no substitution, no here-document and no second way to spell a word.
//     `|&` is not an operator here: it pipes the downloader's own messages
//     too, and `curl -v` prints a request line the agent wrote the path of.
//   - Every command in it is `curl` or `wget` with options from a short list
//     that cannot move the connection and URL operands on trusted hosts, or
//     an interpreter from a short list with no inline-code option, each
//     optionally behind a bare `sudo`. Any other program (echo, xargs, env,
//     cd, an assignment, a shell keyword) is a doubt.
//
// Every doubt keeps the BLOCK, and "I do not recognise this" is a doubt
// here: this file only ever lowers, so what it cannot read stays as main
// decides it. The lists grow by evidence, one entry at a time.
//
// # What it does not cover
//
// Tool calls (the MCP evaluator has its own rules), path-scoped entries
// (`host/org/*`), rules about where data is sent, and state outside the
// command: a `~/.curlrc` already on disk, an alias, a proxy variable set by
// an earlier command.

// builtinTrustedSourceRules are the built-in checks of the download-and-run
// family: a downloader piped to an interpreter (structural.go), and a
// downloaded file that a later statement runs (stateful.go).
var builtinTrustedSourceRules = []string{"st-block-pipe-to-interpreter", "sf-block-download-execute"}

// TrustedSource lowers the download-and-run family's findings for a command
// that is nothing but downloads from trusted hosts and the interpreters that
// run them. A nil *TrustedSource lowers nothing.
type TrustedSource struct {
	hosts *EgressAllowlist
	rules map[string]bool
}

// NewTrustedSource builds the lowering for the operator's trusted_hosts
// entries and the ids of the pack rules that set audit_on_trusted_source. The
// built-in checks of the family are always included. It returns the entries
// it could not read as a host, a `*.host` wildcard or an IP address; those
// are ignored.
func NewTrustedSource(entries, ruleIDs []string) (*TrustedSource, []string) {
	hosts, invalid := NewEgressAllowlist(entries)
	rules := make(map[string]bool, len(ruleIDs)+len(builtinTrustedSourceRules))
	for _, id := range builtinTrustedSourceRules {
		rules[id] = true
	}
	for _, id := range ruleIDs {
		rules[id] = true
	}
	return &TrustedSource{hosts: hosts, rules: rules}, invalid
}

// Covers reports whether ruleID is in the family.
func (t *TrustedSource) Covers(ruleID string) bool {
	return t != nil && t.rules[ruleID]
}

// trusts reports whether host (normalized by the URL reader) is loopback as
// every downloader resolves it, or on the operator's list.
func (t *TrustedSource) trusts(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip, isIP := parseHostIP(host); isIP && (ip.Is4() && ip.IsLoopback() || ip == netip.IPv6Loopback()) {
		return true
	}
	return t.hosts.Lists(host)
}

// TrustedHosts returns the hosts raw downloads from, sorted, when raw is in
// the plain subset, every command in it is a download this file reads
// completely or a plain interpreter call, there is at least one download,
// and every host is trusted. ok is false in every other case.
func (t *TrustedSource) TrustedHosts(raw string) (hosts []string, ok bool) {
	if t == nil {
		return nil, false
	}
	commands, plain := plainCommands(raw)
	if !plain {
		return nil, false
	}
	seen := map[string]bool{}
	downloads := 0
	for _, words := range commands {
		if words[0] == "sudo" {
			if words = words[1:]; len(words) == 0 {
				return nil, false
			}
		}
		switch prog := words[0]; {
		case prog == "curl" || prog == "wget":
			named, read := plainDownloadHosts(prog, words[1:])
			if !read {
				return nil, false
			}
			for _, h := range named {
				if !t.trusts(h) {
					return nil, false
				}
				seen[h] = true
			}
			downloads++
		case plainInterpreters[prog]:
			if !plainInterpreterArgs(words[1:]) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	if downloads == 0 {
		return nil, false
	}
	for h := range seen {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return hosts, true
}

// plainWordBytes are the bytes a word of the plain subset may hold, besides
// ASCII letters and digits. None of them starts an expansion, a quote, a
// glob, a redirect or a comment in sh, bash, zsh, dash or ksh.
const plainWordBytes = "._/:=+,-"

// plainCommands splits raw into its commands, each a list of words, when raw
// is in the plain subset: words of letters, digits and plainWordBytes,
// separated by spaces, joined by `|`, `||`, `&&`, `;` or `&`. A final
// `;` or `&` may end the line. ok is false for any other byte, any other
// operator, an empty command, or a word that starts with `=` (zsh expands
// `=name` to a path).
func plainCommands(raw string) (commands [][]string, ok bool) {
	raw = strings.Trim(raw, " \t\n") // insignificant at either end of a line
	if raw == "" {
		return nil, false
	}
	isOperator := func(c byte) bool { return c == '|' || c == '&' || c == ';' }
	for i := 0; i < len(raw); {
		start := i
		for i < len(raw) && !isOperator(raw[i]) {
			c := raw[i]
			letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if !letter && c != ' ' && strings.IndexByte(plainWordBytes, c) < 0 {
				return nil, false
			}
			i++
		}
		words := strings.Split(strings.Trim(raw[start:i], " "), " ")
		kept := words[:0]
		for _, w := range words {
			if w == "" {
				continue // a run of spaces
			}
			if w[0] == '=' {
				return nil, false
			}
			kept = append(kept, w)
		}
		if len(kept) == 0 {
			return nil, false
		}
		commands = append(commands, kept)
		if i == len(raw) {
			break
		}
		opStart := i
		for i < len(raw) && isOperator(raw[i]) {
			i++
		}
		switch op := raw[opStart:i]; op {
		case "|", "||", "&&":
			if strings.Trim(raw[i:], " ") == "" {
				return nil, false // nothing after a joining operator
			}
		case ";", "&":
			if strings.Trim(raw[i:], " ") == "" {
				return commands, true // the line ends with a terminator
			}
		default:
			return nil, false
		}
	}
	return commands, true
}

// The options plainDownloadHosts accepts. None of them can change where the
// connection goes, add a transfer, or keep an earlier file in place of the
// download. Everything else is a doubt, including options that are harmless
// but not listed.
var (
	plainCurlFlags     = "fsSLvN46O" // booleans, alone or clustered
	plainCurlLongFlags = setOf("fail", "fail-with-body", "silent", "show-error", "location", "compressed",
		"no-progress-meter", "remote-name", "verbose", "ipv4", "ipv6", "tlsv1.2", "tlsv1.3", "http1.1", "http2")
	plainCurlNumbers = setOf("-m", "--max-time", "--connect-timeout", "--retry", "--retry-delay", "--retry-max-time")
	plainCurlOutputs = setOf("-o", "--output")

	plainWgetFlags     = "qv46"
	plainWgetLongFlags = setOf("quiet", "verbose", "no-verbose", "https-only")
	plainWgetNumbers   = setOf("-T", "--timeout", "-t", "--tries")
	plainWgetOutputs   = setOf("-O", "--output-document")

	plainDownloadSchemes = setOf("http", "https")
)

// plainDownloadHosts reads the argv of a curl or wget call in the plain
// subset and returns the hosts of its URL operands. ok is false unless every
// word is read: a listed option, with its value when it takes one, or a URL
// operand whose scheme is http or https (or absent) and whose host is a
// literal, and there is at least one operand.
//
// A value is the next word (`-m 20`, `--output f`); wget also takes it after
// `=` (`--tries=2`) or attached to `-O` (`-qO-`). A numeric option's value
// must be a number, so an option can never swallow a word that the real tool
// would read as something else.
func plainDownloadHosts(prog string, words []string) ([]string, bool) {
	flags, longFlags, numbers, outputs := plainCurlFlags, plainCurlLongFlags, plainCurlNumbers, plainCurlOutputs
	wget := prog == "wget"
	if wget {
		flags, longFlags, numbers, outputs = plainWgetFlags, plainWgetLongFlags, plainWgetNumbers, plainWgetOutputs
	}
	value := func(option, v string) bool {
		if numbers[option] {
			return isPlainNumber(v)
		}
		return outputs[option] && v != ""
	}
	var hosts []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case numbers[w] || outputs[w]:
			if i+1 >= len(words) || !value(w, words[i+1]) {
				return nil, false
			}
			i++
		case strings.HasPrefix(w, "--"):
			name, v, attached := strings.Cut(w, "=")
			if attached {
				if !wget || !value(name, v) {
					return nil, false
				}
			} else if !longFlags[w[2:]] {
				return nil, false
			}
		case strings.HasPrefix(w, "-"):
			if w == "-" {
				return nil, false
			}
			cluster := w[1:]
			if wget {
				// `-qO-`: booleans, then O with its value attached.
				if j := strings.IndexByte(cluster, 'O'); j >= 0 {
					if j+1 == len(cluster) {
						return nil, false
					}
					cluster = cluster[:j]
				}
			}
			for j := 0; j < len(cluster); j++ {
				if strings.IndexByte(flags, cluster[j]) < 0 {
					return nil, false
				}
			}
		default:
			// A host written with a trailing dot (`127.0.0.1.`) goes to the
			// resolver in curl, and the URL reader below drops the dot. Read
			// on the word, not on a parse of it: a host's dot is followed by
			// `/`, `:` or the end of the word.
			if strings.HasSuffix(w, ".") || strings.Contains(w, "./") || strings.Contains(w, ".:") {
				return nil, false
			}
			eps, ok := authorityEndpoints(w, false, plainDownloadSchemes)
			if !ok || len(eps) == 0 {
				return nil, false
			}
			for _, e := range eps {
				hosts = append(hosts, e.host)
			}
		}
	}
	return hosts, len(hosts) > 0
}

// isPlainNumber reports whether v is digits with at most one decimal point.
func isPlainNumber(v string) bool {
	digits, points := 0, 0
	for i := 0; i < len(v); i++ {
		switch {
		case v[i] >= '0' && v[i] <= '9':
			digits++
		case v[i] == '.':
			points++
		default:
			return false
		}
	}
	return digits > 0 && points <= 1
}

// plainInterpreters are the interpreters a plain command may run. A family
// rule that fires on another one is not lowered.
var plainInterpreters = setOf("sh", "bash", "zsh", "dash", "ksh", "python", "python3", "node", "ruby", "perl")

// plainInterpreterArgs reports whether an interpreter's argv carries no
// option besides `-` and `-s` (read the program from stdin). Words after
// `--` are the script's own arguments. An inline-code option (`-c`, `-e`)
// is a doubt like any other option: its text would be a second program.
// A `+` word is an option too: every shell on the list reads `+c word` as
// `-c word`.
func plainInterpreterArgs(words []string) bool {
	for _, w := range words {
		if w == "--" {
			return true
		}
		if (w[0] == '-' || w[0] == '+') && w != "-" && w != "-s" {
			return false
		}
	}
	return true
}

// TrustedSourceDetail is the detail of the `downgraded` note for hosts.
func TrustedSourceDetail(hosts []string) string {
	return "trusted-source:" + strings.Join(hosts, ",")
}

// TrustedSourceReason is appended to a lowered finding's reason.
func TrustedSourceReason(hosts []string) string {
	return " [downgraded to AUDIT: the command only downloads from a trusted host (" + strings.Join(hosts, ", ") + ")]"
}

// Lower returns findings with the family's BLOCK and REQUIRE_APPROVAL
// findings lowered to AUDIT when ctx's command only downloads from trusted
// hosts, and notes each lowering on ctx. Every other finding is returned as
// it is; with nothing to lower the slice is returned unchanged.
func (t *TrustedSource) Lower(ctx *AnalysisContext, findings []Finding) []Finding {
	if t == nil || ctx == nil {
		return findings
	}
	var hosts []string
	checked, ok := false, false
	out := findings
	for i, f := range findings {
		if !t.rules[f.RuleID] || (f.Decision != "BLOCK" && f.Decision != "REQUIRE_APPROVAL") {
			continue
		}
		if !checked {
			hosts, ok = t.TrustedHosts(ctx.RawCommand)
			checked = true
		}
		if !ok {
			return findings
		}
		if &out[0] == &findings[0] {
			out = append([]Finding(nil), findings...)
		}
		out[i].Decision = "AUDIT"
		out[i].Reason = f.Reason + TrustedSourceReason(hosts)
		ctx.AddNote(NoteDowngraded, f.RuleID, TrustedSourceDetail(hosts))
	}
	return out
}
