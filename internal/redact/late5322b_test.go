package redact

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/datalabel"
)

// before5322bStages is the late stage as main ran it before stage5322b, and
// the functions below are main's record at every entry point: the early
// stage, unchanged, then these stages, and for an object the lateNamed walk.
// On the repository's test commands and tool-call argument sets they return
// byte for byte what main's functions return (the #5322 replay).
var before5322bStages = []lateStage{stage5294, stage5306, stage5322}

func before5322bRedact(s string) string { return lateText(before5322bStages, redactEarly(s)) }
func before5322bRedactArgs(a []string) []string {
	return lateArgsIn(before5322bStages, redactArgsEarly(a))
}
func before5322bRedactWithLabels(s string, l func(string) []datalabel.Span) string {
	return lateText(before5322bStages, redactWithLabelsEarly(s, l))
}
func before5322bRedactArgsWithLabels(a []string, l func(string) []datalabel.Span) []string {
	return lateArgsIn(before5322bStages, redactArgsWithLabelsEarly(a, l))
}
func before5322bObject(m map[string]interface{}) map[string]interface{} {
	return lateNamed(lateObjectIn(before5322bStages, m), "")
}

// seps5322b are assignment separators in every spelling a rule of the
// package reads: plain, escaped, := and ?=, and PowerShell's quotes.
var seps5322b = []string{
	`=`, `: `, `":"`, `": "`, `': '`, ` = "`, `\":\"`, `\": \"`, `\\\":\\\"`, `\': \'`, ` := "`, `:=`, ` ?= `, `=\"`,
	"`\":`\"", "`\" : `\"", "`': `'", "\\`\\\":\\`\\\"", "=`\"", ": `\"", "`\": ", `"":""`, `"" : ""`, `'':''`, `=""`, `=''`, `"": `,
	"`\" := `\"", `"" ?= ""`, "`\":\\\"", `\":""`, `""":""`,
}

// parts5322b adds to #5322's parts the camelCase names, PowerShell's quotes,
// and values that read as names from code.
func parts5322b(r *rand.Rand) []string {
	parts := append(property5322Parts(r), camelNames5322...)
	parts = append(parts, "Token", "maxTokens", "tokenCount", "cancellationToken", "TokenToken", "aToken", "1Token",
		"`\"", "`'", `""`, `''`, "`", "``", "\\`\\\"", "{`\"", `{""`, ` = ""`, "(", "$b = \"",
		"process.env.ACCESS_TOKEN", "response.data.accessToken", "fetchTokenV2(ctx)", "lastModifiedDateTime", ",user=", "+read()")
	for i := 0; i < 24; i++ {
		parts = append(parts, cred5322(6+r.IntN(30)), cred5322(6+r.IntN(20))+"`", strings.Repeat("aBQd", 2+r.IntN(5)))
	}
	return parts
}

// text5322b returns a generator of texts: half random splices, half an
// assignment in one of seps5322b between random parts.
func text5322b(r *rand.Rand) (splice func(int) string, text func() string) {
	parts := parts5322b(r)
	names := append(append([]string{}, names5322Internal...), camelNames5322...)
	names = append(names, camelNames5322...)
	splice = func(max int) string {
		var sb strings.Builder
		for n := 1 + r.IntN(max); n > 0; n-- {
			sb.WriteString(parts[r.IntN(len(parts))])
		}
		return sb.String()
	}
	text = func() string {
		if r.IntN(2) == 0 {
			return splice(10)
		}
		v := parts[r.IntN(len(parts))]
		switch r.IntN(6) {
		case 0:
			v = "Bearer " + v
		case 1:
			v = "sid=" + v
		case 2:
			v += "`\"}"
		}
		return splice(3) + names[r.IntN(len(names))] + seps5322b[r.IntN(len(seps5322b))] + v + splice(3)
	}
	return splice, text
}

// mergedInto5294b is the negative control: stage5322b's rules run inside
// #5294's stage. In an argument list they then hide `fooToken=<v>` in the
// argument pass, the cookie pattern no longer matches `-b fooToken=…` on the
// joined line, and the record shows the `-b fooToken=` main hid.
var mergedInto5294b = []lateStage{func(s string) string { return stage5322b(stage5294(s)) }, stage5306, stage5322}

// TestLate5322b_NeverShowsMoreThanMain is the invariant: on generated inputs,
// at every entry point, with and without data labels, the result never shows
// a character main's record hides. The positive control counts inputs whose
// record changes; the negative control must be caught at least once.
func TestLate5322b_NeverShowsMoreThanMain(t *testing.T) {
	r := rand.New(rand.NewPCG(5322, 77))
	eng := labelEngine(t, fixedLabels()...)
	splice, text := text5322b(r)
	changed := map[string]int{}
	caught := 0
	check := func(form, in, ref, out string) {
		if ref != out {
			changed[form]++
		}
		if why := showsMore(in, ref, out); why != "" {
			t.Fatalf("%s %s\n  input: %q\n  main:  %q\n  new:   %q", form, why, in, ref, out)
		}
	}
	line := func(a []string) string { return strings.Join(strings.Fields(strings.Join(a, " ")), " ") }
	const texts = 12000
	for i := 0; i < texts; i++ {
		in := text()
		check("Redact", in, before5322bRedact(in), Redact(in))
		check("RedactWithLabels", in, before5322bRedactWithLabels(in, eng.Spans), RedactWithLabels(in, eng.Spans))
		args := strings.Fields(in)
		if r.IntN(4) == 0 {
			args = []string{splice(3), splice(3), splice(3)}
		}
		ref := line(before5322bRedactArgs(args))
		check("RedactArgs", line(args), ref, line(RedactArgs(args)))
		check("RedactArgsWithLabels", line(args), line(before5322bRedactArgsWithLabels(args, eng.Spans)),
			line(RedactArgsWithLabels(args, eng.Spans)))
		if showsMore(line(args), ref, line(lateArgsIn(mergedInto5294b, redactArgsEarly(args)))) != "" {
			caught++
		}
	}
	keys := []string{"key", "value", "name", "Key", "Value", "Name", "Value", "value", "host_key", "accessToken", "idToken",
		"nextPageToken", "password", "token", "note", "command", "env", "default", "sort_key", "Cookie", "authorization"}
	keyNames := []string{"STRIPE_KEY", "DB_PASSWORD", "accessToken", "RefreshToken", "X-API-Key", "NODE_ENV", "Authorization",
		"client_secret", "maxTokens"}
	var object func(depth int) map[string]interface{}
	object = func(depth int) map[string]interface{} {
		o := map[string]interface{}{}
		for n := 1 + r.IntN(4); n > 0; n-- {
			k := keys[r.IntN(len(keys))]
			switch {
			case depth < 3 && r.IntN(3) == 0:
				o[k] = object(depth + 1)
			case r.IntN(5) == 0:
				o[k] = []interface{}{splice(3), object(depth + 1), splice(2)}
			case strings.EqualFold(k, "key") || strings.EqualFold(k, "name"):
				o[k] = keyNames[r.IntN(len(keyNames))]
			default:
				o[k] = splice(4)
			}
		}
		return o
	}
	named := 0
	const objects = 6000
	for i := 0; i < objects; i++ {
		o := object(0)
		ib, _ := json.Marshal(o)
		mb, _ := json.Marshal(before5322bObject(redactArgumentsEarly(o)))
		nb, _ := json.Marshal(RedactArguments(o))
		check("RedactArguments", string(ib), string(mb), string(nb))
		mlb, _ := json.Marshal(before5322bObject(redactArgumentsWithLabelsEarly(o, eng.Spans)))
		nlb, _ := json.Marshal(RedactArgumentsWithLabels(o, eng.Spans))
		check("RedactArgumentsWithLabels", string(ib), string(mlb), string(nlb))
		sb, _ := json.Marshal(lateNamed(lateObjectIn(lateStages, redactArgumentsEarly(o)), ""))
		if string(sb) != string(nb) {
			named++
		}
	}
	t.Logf("%d texts, %d objects; records that differ from main's: %v; objects the lateNamedTokens walk changed: %d; "+
		"argument lists the merged stage shows more of: %d", texts, objects, changed, named, caught)
	for _, form := range []string{"Redact", "RedactWithLabels", "RedactArgs", "RedactArgsWithLabels", "RedactArguments", "RedactArgumentsWithLabels"} {
		if changed[form] < 300 {
			t.Errorf("%s: only %d generated inputs reach the new rules; the property says little", form, changed[form])
		}
	}
	if named < 100 {
		t.Errorf("only %d generated objects reach the lateNamedTokens walk; the property says little about it", named)
	}
	if caught == 0 {
		t.Errorf("the merged stage never showed more on the generated inputs: the check does not bite here")
	}
}

// late5322bInputs are texts for the parity tests: every name in every
// separator with values either side of the tests, and random splices.
func late5322bInputs() []string {
	v := cred5306()
	var inputs []string
	for _, n := range append(append([]string{}, names5322Internal...), camelNames5322...) {
		for _, sep := range seps5322b {
			for _, val := range []string{v, "Bearer " + v[:8], "sid=" + v, v[:7] + "`", v[:8] + "\\`", ",user=" + v} {
				inputs = append(inputs, "$b = \"{`\""+n+sep+val+"`\"}\"", n+sep+val)
			}
		}
	}
	// A second name inside the first one's value, which FindAll passes over.
	inputs = append(inputs, "", `""`, "`", `"`, "=`\"", "password =`\"abcpassword`\":`\""+v, `accessToken="refreshToken=`+v+`"`,
		"accessToken=Token=refreshToken="+v, "a accessTokenToken: "+v, "Token="+v, "\u212aEY`\":`\""+v, "coo\u212aie\"\":\"\"sid="+v)
	_, text := text5322b(rand.New(rand.NewPCG(8, 9)))
	for i := 0; i < 6000; i++ {
		inputs = append(inputs, text())
	}
	return inputs
}

// TestLate5322b_HideMatchesPlainRegexp: on every input, each PowerShell rule's
// scan hides exactly what the plain regexp's matches and the value test give,
// so powerShellStarts misses no position, and the text's gate refuses none
// that a rule matches.
func TestLate5322b_HideMatchesPlainRegexp(t *testing.T) {
	inputs := late5322bInputs()
	for _, r := range powerShellRules {
		changed := 0
		for _, in := range inputs {
			var b strings.Builder
			pos := 0
			for _, loc := range r.re.FindAllStringSubmatchIndex(in, -1) {
				if vs, ve, ok := r.valueSpan(in, loc[2], loc[3]); ok {
					b.WriteString(in[pos:vs])
					b.WriteString(redactedPlaceholder)
					pos = ve
				}
			}
			b.WriteString(in[pos:])
			want := b.String()
			if got := r.hide(in, powerShellStarts(in)); got != want {
				t.Fatalf("rule %q on %q\n got %q\nwant %q", r.twin, in, got, want)
			}
			if want != in {
				changed++
				if got := hideAt([]escapedRule{r}, powerShellStarts, in); hidePowerShellQuoted(in) == in && got != in {
					t.Fatalf("rule %q matches %q, which the gate refuses", r.twin, in)
				}
			}
		}
		if changed < 20 {
			t.Errorf("rule %q hides something in only %d inputs; the parity says little", r.twin, changed)
		}
	}
}

// TestLate5322b_CamelScanMatchesRegexp: hideCamelTokens, the anchored pattern
// tried at each "Token", hides what the unanchored pattern's matches would.
func TestLate5322b_CamelScanMatchesRegexp(t *testing.T) {
	plain := regexp.MustCompile(`[A-Za-z0-9]` + strings.TrimPrefix(camelToken.String(), "^"))
	changed := 0
	for _, in := range late5322bInputs() {
		var b strings.Builder
		pos := 0
		for _, loc := range plain.FindAllStringSubmatchIndex(in, -1) {
			v := in[loc[2]:loc[3]]
			if credentialLike(v) && !identifierLike(v, strings.HasPrefix(in[loc[3]:], "(")) && !followsEmptyString(in, loc[2]) {
				b.WriteString(in[pos:loc[2]])
				b.WriteString(redactedPlaceholder)
				pos = loc[3]
			}
		}
		b.WriteString(in[pos:])
		if got, want := hideCamelTokens(in), b.String(); got != want {
			t.Fatalf("hideCamelTokens(%q)\n got %q\nwant %q", in, got, want)
		}
		if b.String() != in {
			changed++
		}
	}
	if changed < 500 {
		t.Fatalf("only %d inputs reach the rule; the parity says little", changed)
	}
}

// TestLate5322b_PowerShellReadsOnlyItsQuotes: the PowerShell rules match none
// of the separators the earlier stages read, so where those decide they add
// nothing.
func TestLate5322b_PowerShellReadsOnlyItsQuotes(t *testing.T) {
	v := "Bearer " + cred5306()
	for _, r := range powerShellRules {
		for _, suf := range r.suffixes {
			for _, sep := range []string{`=`, `: `, `":"`, `": "`, `='`, `\":\"`, `\\\": \\\"`, ` := "`, ` ?= `, `=\"`} {
				if in := suf + sep + v; r.re.MatchString(in) {
					t.Errorf("rule %q matches %q", r.twin, in)
				}
			}
		}
	}
}

// TestLate5322b_IdentifierLike: what the *Token rule leaves readable, and how
// often a generated value would pass for a name.
func TestLate5322b_IdentifierLike(t *testing.T) {
	for _, c := range []struct {
		v      string
		called bool
		want   bool
	}{
		{"refreshTokenValue", false, true},
		{"CancellationToken", false, true},
		{"HTTPServerToken", false, true},
		{"userNameList", false, true}, // four letters a word
		{"process.env.X", false, true},
		{"process.env.OAUTH2_TOKEN", false, true},
		{"cfg.auth01.token", false, true},
		{"cfg.auth012.token", false, false}, // three digits
		{"oauth2AccessToken", false, true},
		{"auth012AccessToken", false, false}, // three digits
		{"oauth2AccessKey", false, false},    // a digit, not a member
		{"nextJSXTagToken", false, true},
		{"nextJSXTagName", false, false}, // 14 letters, 4 words
		{"fetchTokenV2", true, true},
		{"fetchTokenV2", false, false},
		{"X-CSRF-Token", false, true},
		{"secrets/Prod/ApiToken", false, true},
		{"aBcDeFgHiJkL", false, false},
		{"AbcDefGhiJkl", false, false}, // three letters a word
		{"Abc.Def.Ghi", false, true},
		{"correctHorse+battery", false, false}, // "+" is in no name
		{"......------", false, false},
	} {
		if got := identifierLike(c.v, c.called); got != c.want {
			t.Errorf("identifierLike(%q, %v) = %v, want %v", c.v, c.called, got, c.want)
		}
	}
	r := rand.New(rand.NewPCG(1, 5322))
	const base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, c := range []struct{ n, perMille int }{{20, 10}, {32, 1}} {
		shown := 0
		const values = 100000
		for i := 0; i < values; i++ {
			b := make([]byte, c.n)
			for k := range b {
				b[k] = base64url[r.IntN(len(base64url))]
			}
			if v := string(b); !credentialLike(v) || identifierLike(v, false) {
				shown++
			}
		}
		t.Logf("%d random values of %d characters: %d would stay readable", values, c.n, shown)
		if shown > values*c.perMille/1000 {
			t.Errorf("%d of %d random values of %d characters would stay readable, want at most %d in 1000", shown, values, c.n, c.perMille)
		}
	}
}

// TestLate5322b_SizeCapAndInput: above lateMaxBytes nothing of the stage
// runs, and the walk never changes the caller's arguments.
func TestLate5322b_SizeCapAndInput(t *testing.T) {
	v := cred5306()
	pad := strings.Repeat("x ", lateMaxBytes/2)
	big := map[string]interface{}{"Key": "HOST_KEY", "Value": v, "content": pad}
	eb, _ := json.Marshal(redactArgumentsEarly(big))
	if fb, _ := json.Marshal(RedactArguments(big)); string(eb) != string(fb) {
		t.Errorf("over the cap RedactArguments must equal the early stage")
	}
	if over := "accessToken=" + v + " # " + pad; Redact(over) != redactEarly(over) {
		t.Errorf("over the cap Redact must equal the early stage")
	}
	in := map[string]interface{}{
		"vars":        []interface{}{map[string]interface{}{"Name": "HOST_KEY", "Value": v}},
		"accessToken": map[string]interface{}{"value": v, "older": []interface{}{v}},
	}
	before, _ := json.Marshal(in)
	out, _ := json.Marshal(RedactArguments(in))
	if after, _ := json.Marshal(in); string(before) != string(after) {
		t.Errorf("RedactArguments modified its input:\n before %s\n after  %s", before, after)
	}
	if strings.Contains(string(out), v[:12]) {
		t.Errorf("RedactArguments = %s", out)
	}
	if RedactArguments(nil) != nil {
		t.Errorf("RedactArguments(nil) is no longer nil")
	}
}
