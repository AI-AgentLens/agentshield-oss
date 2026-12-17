package redact

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/datalabel"
)

// Main's record, for the property below: the early stage and main's late
// stage (mainLateStages), at every entry point. On the repository's 14,790
// distinct test commands and 10,879 tool-call argument sets these return
// byte for byte what main's functions return, at all six entry points (the
// #5306 replay); the early stage is main's code unchanged.
func mainRedact5306(s string) string { return lateText(mainLateStages, redactEarly(s)) }
func mainRedactArgs5306(a []string) []string {
	return lateArgsIn(mainLateStages, redactArgsEarly(a))
}
func mainRedactArguments5306(m map[string]interface{}) map[string]interface{} {
	return lateObjectIn(mainLateStages, redactArgumentsEarly(m))
}
func mainRedactWithLabels5306(s string, l func(string) []datalabel.Span) string {
	return lateText(mainLateStages, redactWithLabelsEarly(s, l))
}
func mainRedactArgsWithLabels5306(a []string, l func(string) []datalabel.Span) []string {
	return lateArgsIn(mainLateStages, redactArgsWithLabelsEarly(a, l))
}
func mainRedactArgumentsWithLabels5306(m map[string]interface{}, l func(string) []datalabel.Span) map[string]interface{} {
	return lateObjectIn(mainLateStages, redactArgumentsWithLabelsEarly(m, l))
}

// showsMore returns a reason when out, a record of in, shows text that ref,
// main's record of in, hides; "" when it does not. Two checks:
//   - every run of out between placeholders is in ref, in order: out is ref
//     with some of its text replaced, and nothing else;
//   - no n-byte run of in that ref does not hold is in out outside its
//     placeholders, for n = 8 and 12 (TestLate_NeverShowsMoreThanEarly's
//     check).
func showsMore(in, ref, out string) string {
	pos := 0
	for _, piece := range strings.Split(out, redactedPlaceholder) {
		if piece == "" {
			continue
		}
		i := strings.Index(ref[pos:], piece)
		if i < 0 {
			return "shows " + piece + ", which is not in main's record"
		}
		pos += i + len(piece)
	}
	// A placeholder's own bytes are not input shown: an input that holds the
	// placeholder's text can line up with a placeholder the new record adds.
	shown := strings.ReplaceAll(out, redactedPlaceholder, "\x00")
	for _, n := range []int{8, 12} {
		for i := 0; i+n <= len(in); i++ {
			if w := in[i : i+n]; !strings.Contains(ref, w) && strings.Contains(shown, w) {
				return "shows " + w + ", which main hid"
			}
		}
	}
	return ""
}

// property5306Parts are the pieces the generated inputs are spliced from: the
// new shapes' names and prefixes, the separators around them, the #5294 and
// early shapes they sit beside, label values, and runs of credential
// characters of the lengths either side of the thresholds.
func property5306Parts(r *rand.Rand) []string {
	gen := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	parts := []string{
		"cfut_", "cfk_", "cfat_", "cfoat_", "cfast_", "github_pat_", "ghs_123456_", "xapp-1-", "xwfp-", "xoxe.xapp-",
		"sk_test_", "rk_org_live_", "AS" + "IA", "HOST_KEY", "AGENT_KEY", "_KEY", "key", "Key", "KEY", "monKEY", "x-auth-key",
		"=", "= ", ": ", "=\"", "='", "\":\"", "\": \"", "'", "\"", " ", "\n", "/", ".", "~/", "_", "-",
		"-b ", "--cookie ", "Cookie: ", "authorization: ", "Bearer ", "token=", "password=", "api_key=", "github_token=",
		"--token ", "-u admin:", "https://u:", "@host/", "[REDACTED]", "CUST-104233", "alice@corp.example.com", "PHOENIX",
		jwt5294(), "eyJ" + gen(alnum, 12),
	}
	for i := 0; i < 24; i++ {
		parts = append(parts, gen(alnum, 8+r.IntN(40)), gen("0123456789abcdef", 18+r.IntN(30)),
			gen(alnum+"_.~+/=-", 16+r.IntN(30)), gen("abcdefghijklmnopqrstuvwxyz_", 18+r.IntN(10)))
	}
	for _, s := range secretShapes(r) {
		parts = append(parts, s.text())
	}
	return parts
}

// TestLate5306_NeverShowsMoreThanMain is the invariant: on generated inputs,
// at every entry point, with and without data labels, the result never shows
// a character main's record hides. The positive control counts inputs whose
// record changes, so a generator that never reaches the new patterns fails.
func TestLate5306_NeverShowsMoreThanMain(t *testing.T) {
	r := rand.New(rand.NewPCG(5306, 5294))
	parts := property5306Parts(r)
	eng := labelEngine(t, fixedLabels()...)
	splice := func(max int) string {
		var sb strings.Builder
		for n := 1 + r.IntN(max); n > 0; n-- {
			sb.WriteString(parts[r.IntN(len(parts))])
		}
		return sb.String()
	}
	changed := map[string]int{}
	check := func(form, in, ref, out string) {
		if ref != out {
			changed[form]++
		}
		if why := showsMore(in, ref, out); why != "" {
			t.Fatalf("%s %s\n  input: %q\n  main:  %q\n  new:   %q", form, why, in, ref, out)
		}
	}
	const texts = 20000
	for i := 0; i < texts; i++ {
		in := splice(10)
		check("Redact", in, mainRedact5306(in), Redact(in))
		check("RedactWithLabels", in, mainRedactWithLabels5306(in, eng.Spans), RedactWithLabels(in, eng.Spans))
		args := strings.Fields(in)
		if r.IntN(4) == 0 {
			// Arguments that are not whitespace-split: a value with spaces.
			args = []string{splice(3), splice(3), splice(3)}
		}
		// An argument list is compared as the line it makes, whitespace runs
		// as one space: RedactArgs re-splits a line its line pass changed
		// (main's stage did too), which moves no character into view.
		line := func(a []string) string { return strings.Join(strings.Fields(strings.Join(a, " ")), " ") }
		check("RedactArgs", line(args), line(mainRedactArgs5306(args)), line(RedactArgs(args)))
		check("RedactArgsWithLabels", line(args), line(mainRedactArgsWithLabels5306(args, eng.Spans)),
			line(RedactArgsWithLabels(args, eng.Spans)))
	}
	keys := []string{"host_key", "HOST_KEY", "key", "licenseKey", "name", "value", "authorization", "password", "note",
		"headers", "Cookie", "command", "token", "space_key", "env"}
	var object func(depth int) map[string]interface{}
	object = func(depth int) map[string]interface{} {
		o := map[string]interface{}{}
		for n := 1 + r.IntN(4); n > 0; n-- {
			k := keys[r.IntN(len(keys))]
			switch {
			case depth < 2 && r.IntN(4) == 0:
				o[k] = object(depth + 1)
			case r.IntN(5) == 0:
				o[k] = []interface{}{splice(3), splice(3)}
			case k == "name":
				o[k] = []string{"LICENSE_KEY", "Authorization", "HOST_KEY", "MODE"}[r.IntN(4)]
			default:
				o[k] = splice(4)
			}
		}
		return o
	}
	const objects = 6000
	for i := 0; i < objects; i++ {
		o := object(0)
		ib, _ := json.Marshal(o)
		mb, _ := json.Marshal(mainRedactArguments5306(o))
		nb, _ := json.Marshal(RedactArguments(o))
		check("RedactArguments", string(ib), string(mb), string(nb))
		mlb, _ := json.Marshal(mainRedactArgumentsWithLabels5306(o, eng.Spans))
		nlb, _ := json.Marshal(RedactArgumentsWithLabels(o, eng.Spans))
		check("RedactArgumentsWithLabels", string(ib), string(mlb), string(nlb))
	}
	t.Logf("%d texts, %d objects; records that differ from main's: %v", texts, objects, changed)
	for _, form := range []string{"Redact", "RedactWithLabels", "RedactArgs", "RedactArgsWithLabels", "RedactArguments", "RedactArgumentsWithLabels"} {
		if changed[form] < 500 {
			t.Errorf("%s: only %d generated inputs reach the new patterns; the property says little", form, changed[form])
		}
	}
}

// TestLate5306_OwnStageIsWhatKeepsTheInvariant is the property's negative
// control, and the reason #5306's patterns are a stage of their own. Run
// inside #5294's stage, the KEY pattern hides a value in the argument pass,
// the cookie pattern then no longer matches the joined line, and the record
// shows the `-b monKEY=` main hid. showsMore must catch that; the shipped
// order must not produce it.
func TestLate5306_OwnStageIsWhatKeepsTheInvariant(t *testing.T) {
	v := cred5306()
	args := []string{"curl", "-b", "monKEY=" + v, "https://example.com"}
	joined := strings.Join(args, " ")
	ref := strings.Join(mainRedactArgs5306(args), " ")
	merged := []lateStage{func(s string) string { return stage5306(stage5294(s)) }}
	bad := strings.Join(lateArgsIn(merged, redactArgsEarly(args)), " ")
	if showsMore(joined, ref, bad) == "" {
		t.Fatalf("the merged stage was expected to show what main hid\n  main:   %q\n  merged: %q", ref, bad)
	}
	if why := showsMore(joined, ref, strings.Join(RedactArgs(args), " ")); why != "" {
		t.Errorf("RedactArgs %s", why)
	}
	if strings.Contains(strings.Join(RedactArgs(args), " "), v[:12]) {
		t.Errorf("RedactArgs shows the value")
	}
}

// TestLate5306_PrescanMatchesPlainRegexp holds the prefix rules' prescanned
// matcher to its plain regexp (a wrong required literal would switch a rule
// off without an error), checks each rule's literal set on every match of
// that rule, and that every rule is exercised.
func TestLate5306_PrescanMatchesPlainRegexp(t *testing.T) {
	if !prefixTokens.HasPrescan() {
		t.Fatalf("the prefix rules have no prescan")
	}
	inputs := late5306Inputs()
	for _, in := range inputs {
		got, want := prefixTokens.FindAllStringIndex(in, -1), prefixTokensRe.FindAllStringIndex(in, -1)
		if len(got) != len(want) {
			t.Fatalf("on %q: prescanned %v, plain %v", in, got, want)
		}
	}
	for i, r := range prefixRules {
		re := regexp.MustCompile(`\b(?:` + r.pattern + `)`)
		matches := 0
		for _, in := range inputs {
			for _, m := range re.FindAllString(in, -1) {
				matches++
				found := false
				for _, l := range r.literals {
					found = found || strings.Contains(m, l)
				}
				if !found {
					t.Errorf("rule %d (%s) matched %q, which holds none of its literals %q", i, r.pattern, m, r.literals)
				}
			}
		}
		if matches == 0 {
			t.Errorf("no input exercises rule %d (%s)", i, r.pattern)
		}
	}
}

// late5306Inputs are texts for the parity tests: each rule's shape, the
// property's parts alone and as an assignment, and random splices of them.
func late5306Inputs() []string {
	v := cred5306()
	inputs := []string{
		"echo " + cfToken5306("cfut"), "x " + cfToken5306("CFUT"), "echo github" + "_pat_" + v, "echo gh" + "s_42_" + v,
		"echo xa" + "pp-1-" + v, "echo XOXE" + ".xapp-" + v, "echo sk_" + "org_test_" + v, "echo AS" + "IA" + strings.Repeat("Q7", 8),
		"HOST_KEY=" + v, "host_\u212aey=" + v, "HOST_\u212aEY = '" + v + "'", "x-auth-key: " + v, "kkey=" + v, "keykey:" + v,
		"plain text with nothing in it", "", "key", "ke", "\u212a", "\xe2", "key=",
	}
	r := rand.New(rand.NewPCG(1, 2))
	parts := property5306Parts(r)
	for _, in := range parts {
		inputs = append(inputs, in, "a "+in+"="+v)
	}
	for i := 0; i < 5000; i++ {
		var sb strings.Builder
		for n := 1 + r.IntN(8); n > 0; n-- {
			sb.WriteString(parts[r.IntN(len(parts))])
		}
		inputs = append(inputs, sb.String())
	}
	return inputs
}

// TestLate5306_KeyScanMatchesRegexp: hideKeyValues, the anchored pattern
// tried at each "key", hides exactly what the unanchored pattern's matches
// would, on every input, the Kelvin sign included. The positive control
// counts inputs it changes.
func TestLate5306_KeyScanMatchesRegexp(t *testing.T) {
	plain := regexp.MustCompile(strings.TrimPrefix(keyValue.String(), "^"))
	changed := 0
	for _, in := range late5306Inputs() {
		var b strings.Builder
		pos := 0
		for _, loc := range plain.FindAllStringSubmatchIndex(in, -1) {
			if credentialLike(in[loc[2]:loc[3]]) {
				b.WriteString(in[pos:loc[2]])
				b.WriteString(redactedPlaceholder)
				pos = loc[3]
			}
		}
		b.WriteString(in[pos:])
		if got, want := hideKeyValues(in), b.String(); got != want {
			t.Fatalf("hideKeyValues(%q)\n got %q\nwant %q", in, got, want)
		}
		if b.String() != in {
			changed++
		}
	}
	if changed < 200 {
		t.Fatalf("only %d inputs reach the KEY rule; the parity says little", changed)
	}
	// (?i) folds the Kelvin sign onto k.
	if out := Redact("HOST_\u212aEY=" + cred5306()); strings.Contains(out, cred5306()) {
		t.Errorf("a KEY name spelt with the Kelvin sign kept its value: %q", out)
	}
}

// TestLate5306_CredentialLike: what the KEY rule and the prefix rules treat
// as a credential.
func TestLate5306_CredentialLike(t *testing.T) {
	for v, want := range map[string]bool{
		cred5306():                                     true,  // mixed case and digits
		strings.Repeat("0a9f", 10):                     true,  // 40 lowercase hex
		strings.Repeat("AB12", 6):                      true,  // uppercase and digits
		strings.Repeat("aBcD", 6):                      true,  // mixed case, no digit
		"6f1c2a9e-4b7d-4e3a-9c5f-1a2b3c4d":             true,  // a UUID's shape
		"Zm9vYmFyYmF6/cXV4+cXV1eA==":                   true,  // base64 with "/" and no "."
		"ey" + "JhbGciOi.ey" + "JzdWIiOi.c2lnbmF0dXJl": true,  // dotted, mixed case
		"reports/2026-12-08.csv.gz":                    false, // a path: "/" and "."
		"/etc/ssl/private/server-2026.key":             false,
		"~/.ssh/id_ed25519_work":                       false,
		"~build-artifacts-cache":                       false, // starts with "~"
		"AWS_SECRET_ACCESS_KEY":                        false, // a variable's name
		"user_session_preferences":                     false, // an identifier
		"settings.page.title.label":                    false,
		"rename_for_the_new_cloudflare":                false,
	} {
		if got := credentialLike(v); got != want {
			t.Errorf("credentialLike(%q) = %v, want %v", v, got, want)
		}
	}
}

// TestLate5306_SizeCap: the stage runs only where #5294's did, so above
// lateMaxBytes the record is still the early stage's.
func TestLate5306_SizeCap(t *testing.T) {
	v := cred5306()
	line := "HOST_KEY=" + v + " echo " + cfToken5306("cfut")
	pad := func(n int) string { return strings.Repeat("x ", n/2) }
	under := line + " # " + pad(lateMaxBytes-len(line)-8)
	if out := Redact(under); showsRun(out, v, 12) || strings.Contains(out, "cfut_") {
		t.Errorf("under the cap the stage must run")
	}
	over := line + " # " + pad(lateMaxBytes+64)
	if Redact(over) != redactEarly(over) {
		t.Errorf("over the cap Redact must equal the early stage")
	}
	args := strings.Fields(over)
	if strings.Join(RedactArgs(args), " ") != strings.Join(redactArgsEarly(args), " ") {
		t.Errorf("over the cap RedactArgs must equal the early stage")
	}
	big := map[string]interface{}{"host_key": v, "content": pad(lateMaxBytes + 64)}
	eb, _ := json.Marshal(redactArgumentsEarly(big))
	fb, _ := json.Marshal(RedactArguments(big))
	if string(eb) != string(fb) {
		t.Errorf("over the cap RedactArguments must equal the early stage")
	}
}
