package redact

import (
	"regexp"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/datalabel"
)

// The late stage (#5294).
//
// A pilot's audit record held a token in plain text: `-H 'authorization: <JWT>'`
// with no scheme word, which no pattern saw. The first fix appended patterns to
// rawSensitivePatterns, and its review showed why that is unsafe: the package
// redacts in several passes (each argument, then the joined line; a value, then
// key=value; a nested object under its nearest secret key), and a new pattern
// that fires in an early pass changes what a later pass sees. A JWT pattern
// hid three segments of a five-segment token, and the key pattern that used to
// hide the whole value then stopped at the placeholder.
//
// So the new patterns never run inside those passes. Every public function is
// the function it was (now xxxEarly, unchanged) followed by the late patterns
// over its OUTPUT. A late pattern can only replace text the early stage left
// visible, so the result never shows what the early stage hid. That holds by
// construction, and TestLate_NeverShowsMoreThanEarly checks it anyway.
//
// A new pattern goes here unless it needs to take part in the early passes,
// and in a stage of its own (lateStages) unless it must take part in an
// existing stage's passes.
//
// Cost. The hook's time budget reserves time for redacting the record
// (internal/cli/hook_budget.go: hookRecordReservePerKiB, budgetScrubCostPerKiB)
// and says a slower redaction must re-measure those constants. The late stage
// is therefore bounded instead: it runs only when the text it would read is
// at most lateMaxBytes. Above that the result is the early stage's, exactly
// what main recorded. Measured on an idle M-series Mac at the cap (a 255 KiB
// command and its argument list): the late stage adds 20 ms on prose and 66 ms
// on the worst text built against the prescans. That is its whole cost,
// whatever the size of the call, and it fits the hook's 1.5 s margin.
// #5306's stage, measured the same way on a loaded M-series Mac (best of three,
// main then branch): Redact on 10 KB of prose 1.2 -> 1.3 ms, on 256 KiB of
// prose 34.6 -> 34.7 ms; on text built against its prescans 2.2 -> 3.3 ms at
// 10 KB, 58 -> 76 ms at 256 KiB, and RedactArgs there 107 -> 135 ms.
// #5322's stage, best of three on an idle M-series Mac, main then branch:
// Redact on 256 KiB of prose 28.9 -> 28.5 ms; on 256 KiB built so a name
// stands before every escaped quote 98.7 -> 133.1 ms, and against every
// prescan of every stage 130.8 -> 161.8 ms, RedactArgs there 225 -> 271 ms.
// Its rules do not each walk the text (see escapedRule.hide): walking it once
// per rule cost 150 ms more on that last text.
// stage5322b, best of nine in one run, main then branch, on 128 KiB: Redact on
// Go source 35.4 -> 35.4 ms and on prose 11.1 -> 11.2 ms; on text that is
// nothing but the shapes it reads, 17.8 -> 30.5 ms at worst.
// stage5322c on 256 KiB: 0.01 ms on prose, 19 ms on text that is nothing but
// placeholders with a tail.
const lateMaxBytes = 256 << 10

var rawLatePatterns = []*regexp.Regexp{
	// An auth header's value under any scheme word or none: `authorization:
	// <token>`, `Authorization: SSWS <token>`, HTTP_AUTHORIZATION=<token>. The
	// value is 12+ credential characters, so prose ("authorization: required
	// for every route") stays readable.
	regexp.MustCompile(`(?i)(?:\b|_)(?:proxy-)?authorization['"]?\s*[=:]\s*['"]?(?:[A-Za-z][A-Za-z0-9_-]*\s+)?[A-Za-z0-9_.~+/=-]{12,}`),
	// The same value given to a flag: --authorization <token>.
	regexp.MustCompile(`(?i)--(?:proxy-)?authorization\s+['"]?[^\s'"-][^\s'"]{11,}`),
	// Other headers that carry a credential as their whole value.
	regexp.MustCompile(`(?i)\bx-(?:api-key|auth-token|access-token)['"]?\s*[=:]\s*['"]?[A-Za-z0-9_.~+/=-]{12,}`),
	regexp.MustCompile(`(?i)\bprivate-token['"]?\s*[=:]\s*['"]?[A-Za-z0-9_.~+/=-]{12,}`),
	// A JWT or JWE by its own shape, wherever it sits: a query parameter, a
	// cookie, a file body. The first segment starts with the encoding of `{"`;
	// the last class takes the rest of the token run, further segments included.
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.~+/=-]{8,}`),
	// A cookie value of 20+ credential characters given to curl. Case matters:
	// -B is another flag in mvn, make and others. A cookie name does not start
	// with "-", so `rsync -b --backup-dir=…` is left alone, and `-b cookies.txt`
	// names a file and has no "=".
	regexp.MustCompile(`(?:^|\s)(?:-b|--cookie)\s+['"]?(?:[^\s'"=;-][^\s'"=;]*=[^\s'";]*;\s*)*[^\s'"=;-][^\s'"=;]*=[A-Za-z0-9_.~+/=%-]{20,}`),
	// The same in a Cookie or Set-Cookie header.
	regexp.MustCompile(`(?i)\b(?:set-)?cookie['"]?\s*[=:]\s*['"]?(?:[^\s'"=;]+=[^\s'";]*;\s*)*[^\s'"=;]+=[A-Za-z0-9_.~+/=%-]{20,}`),
}

// lateHandLiterals are required literals for the late patterns regexlit
// derives none for. TestLate_PrescanMatchesPlainRegexp holds each prescanned
// matcher to its plain regexp.
var lateHandLiterals = map[string][]string{
	rawLatePatterns[5].String(): {"-b", "--cookie"},
}

var latePatterns = func() []lateMatcher {
	out := make([]lateMatcher, len(rawLatePatterns))
	for i, re := range rawLatePatterns {
		m := prescanned([]*regexp.Regexp{re})[0]
		if lits, ok := lateHandLiterals[re.String()]; ok && !m.HasPrescan() {
			m = m.WithRequiredLiterals(lits, false)
		}
		out[i] = m
	}
	return out
}()

// lateMatcher is what prescanned returns.
type lateMatcher interface {
	ReplaceAllString(src, repl string) string
	FindAllStringIndex(s string, n int) [][]int
	HasPrescan() bool
}

// lateStage is one pass of late patterns over a text: it returns the text
// with every match it finds replaced by the placeholder. A stage only replaces
// text, so what it is given hidden stays hidden.
type lateStage func(string) string

// lateStages run in order, each over the WHOLE output of the stage before it:
// for an argument list, every argument and then the joined line; for a JSON
// object, every value and its `key: value`. #5306's patterns are a stage of
// their own rather than more entries in #5294's list, because inside a stage
// a pattern that fires on one argument changes what the joined-line pass sees:
// with `-b` and `monKEY=<value>` as two arguments, hiding the value in the
// argument pass stops the cookie pattern's whole-line match, and the record
// shows the `-b monKEY=` main hid. As a later stage it can only replace text
// #5294's stage left visible (TestLate5306_NeverShowsMoreThanMain). #5322's
// rules (escaped JSON, := and ?=) are a stage of their own for the same
// reason (TestLate5322_NeverShowsMoreThanMain), and so are the camelCase
// *Token names and PowerShell's quotes (TestLate5322b_NeverShowsMoreThanMain).
// The rest of a key behind a placeholder is the last stage, so it sees every
// placeholder (TestLate5322c_NeverShowsMoreThanMain).
var lateStages = []lateStage{stage5294, stage5306, stage5322, stage5322b, stage5322c}

// mainLateStages is the late stage as main ran it before #5306. Tests hold
// the result to it.
var mainLateStages = []lateStage{stage5294}

// stage5294 is the late stage #5294 added: rawLatePatterns, in order.
func stage5294(s string) string {
	for _, p := range latePatterns {
		s = p.ReplaceAllString(s, redactedPlaceholder)
	}
	return s
}

// redactLate applies the late stages to text the early stage has redacted.
func redactLate(s string) string { return lateText(lateStages, s) }

func lateText(stages []lateStage, s string) string {
	for _, st := range stages {
		s = stageText(st, s)
	}
	return s
}

// stageText is one stage over one text. Above lateMaxBytes it does not run,
// as main's late stage did not.
func stageText(st lateStage, s string) string {
	if s == "" || s == redactedPlaceholder || len(s) > lateMaxBytes {
		return s
	}
	return st(s)
}

// lateArgs is the late stage for an argument list: each argument, then the
// joined line, as RedactArgs does it, for a secret whose pattern spans a split
// (`-b` and its cookie are two arguments). Each stage does both passes.
func lateArgs(args []string) []string { return lateArgsIn(lateStages, args) }

func lateArgsIn(stages []lateStage, args []string) []string {
	if args == nil {
		return nil
	}
	total := len(args)
	for _, a := range args {
		total += len(a)
	}
	if total > lateMaxBytes {
		return args
	}
	for _, st := range stages {
		args = stageArgs(st, args)
	}
	return args
}

func stageArgs(st lateStage, args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = stageText(st, a)
	}
	joined := strings.Join(out, " ")
	if redacted := stageText(st, joined); redacted != joined {
		return strings.Fields(redacted)
	}
	return out
}

// lateKeyed is a stage for a string under a key: the value itself, and the
// header or assignment its key spells ({"authorization": "<token>"},
// {"Cookie": "sid=…"}, {"host_key": "<value>"}). When `key: value` redacts
// where the value alone does not, the whole value goes, as in the early
// stage's keyed.
func lateKeyed(st lateStage, key, s string) string {
	out := stageText(st, s)
	if key == "" || out == redactedPlaceholder || s == "" {
		return out
	}
	if stageText(st, key+": "+s) != key+": "+out {
		return redactedPlaceholder
	}
	return out
}

func lateValue(st lateStage, key string, v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		return lateKeyed(st, key, t)
	case map[string]interface{}:
		return lateObjectWalk(st, t)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = lateValue(st, key, e)
		}
		return out
	default:
		return v
	}
}

// lateObject is the late stage for a decoded JSON object the early stage has
// redacted. A {"name": "Authorization", "value": "<token>"} pair is judged by
// its name, as the early stage judges such pairs. Then #5322's walk judges a
// value named by a "key" sibling or by a key above it (lateNamed), and a second
// walk does so for the names and field spellings the first does not read
// (lateNamedTokens).
func lateObject(args map[string]interface{}) map[string]interface{} {
	if args == nil || stringBytes(args, 0) > lateMaxBytes {
		return args
	}
	return lateNamedTokens(lateNamed(lateObjectIn(lateStages, args), ""), "")
}

func lateObjectIn(stages []lateStage, args map[string]interface{}) map[string]interface{} {
	if args == nil || stringBytes(args, 0) > lateMaxBytes {
		return args
	}
	for _, st := range stages {
		args = lateObjectWalk(st, args)
	}
	return args
}

// stringBytes is the number of bytes in v's strings and keys, counted until
// it passes lateMaxBytes (the walk stops early on a large object).
func stringBytes(v interface{}, n int) int {
	if n > lateMaxBytes {
		return n
	}
	switch t := v.(type) {
	case string:
		return n + len(t)
	case map[string]interface{}:
		for k, e := range t {
			n = stringBytes(e, n+len(k))
		}
	case []interface{}:
		for _, e := range t {
			n = stringBytes(e, n)
		}
	}
	return n
}

func lateObjectWalk(st lateStage, args map[string]interface{}) map[string]interface{} {
	name, _ := args["name"].(string)
	out := make(map[string]interface{}, len(args))
	for k, v := range args {
		out[k] = lateValue(st, k, v)
		if s, ok := out[k].(string); ok && k == "value" && name != "" {
			out[k] = lateKeyed(st, name, s)
		}
	}
	return out
}

// Redact returns input with its secrets replaced by [REDACTED].
func Redact(input string) string { return redactLate(redactEarly(input)) }

// RedactArgs redacts a whitespace-split argument list. See redactArgsEarly for
// the two passes; the late stage then runs over their result.
func RedactArgs(args []string) []string { return lateArgs(redactArgsEarly(args)) }

// RedactArguments returns a redacted deep copy of a decoded JSON object, such
// as an MCP tool call's arguments. See redactArgumentsEarly.
func RedactArguments(args map[string]interface{}) map[string]interface{} {
	return lateObject(redactArgumentsEarly(args))
}

// RedactWithLabels returns text with its secrets and data-label values masked.
// See redactWithLabelsEarly.
func RedactWithLabels(text string, labels func(string) []datalabel.Span) string {
	return redactLate(redactWithLabelsEarly(text, labels))
}

// RedactArgsWithLabels is RedactArgs for arguments that may carry data-label
// values. See redactArgsWithLabelsEarly.
func RedactArgsWithLabels(args []string, labels func(string) []datalabel.Span) []string {
	return lateArgs(redactArgsWithLabelsEarly(args, labels))
}

// RedactArgumentsWithLabels is RedactArguments for arguments that may carry
// data-label values. See redactArgumentsWithLabelsEarly.
func RedactArgumentsWithLabels(args map[string]interface{}, labels func(string) []datalabel.Span) map[string]interface{} {
	return lateObject(redactArgumentsWithLabelsEarly(args, labels))
}
