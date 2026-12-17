package redact

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/datalabel"
)

// before5322Stages is the late stage as main ran it before #5322, and the
// functions below are main's record at every entry point: the early stage,
// unchanged, then these stages, with no lateNamed walk. On the repository's
// 14,790 distinct test commands and 10,879 tool-call argument sets they
// return byte for byte what main's functions return, at all six entry points
// (the #5322 replay).
var before5322Stages = []lateStage{stage5294, stage5306}

func before5322Redact(s string) string { return lateText(before5322Stages, redactEarly(s)) }
func before5322RedactArgs(a []string) []string {
	return lateArgsIn(before5322Stages, redactArgsEarly(a))
}
func before5322RedactArguments(m map[string]interface{}) map[string]interface{} {
	return lateObjectIn(before5322Stages, redactArgumentsEarly(m))
}
func before5322RedactWithLabels(s string, l func(string) []datalabel.Span) string {
	return lateText(before5322Stages, redactWithLabelsEarly(s, l))
}
func before5322RedactArgsWithLabels(a []string, l func(string) []datalabel.Span) []string {
	return lateArgsIn(before5322Stages, redactArgsWithLabelsEarly(a, l))
}
func before5322RedactArgumentsWithLabels(m map[string]interface{}, l func(string) []datalabel.Span) map[string]interface{} {
	return lateObjectIn(before5322Stages, redactArgumentsWithLabelsEarly(m, l))
}

// names5322Internal are the names the property and the parity tests splice:
// at least one per rule, and words that only contain one.
var names5322Internal = []string{
	"aws_secret_access_key", "AWS_SESSION_TOKEN", "github_token", "github_pat", "gh_token", "api_key", "apiKey",
	"api-key", "secret_key", "access_token", "auth_token", "token", "_token", "deploy_token", "password", "passwd",
	"pwd", "secret", "client_secret", "authorization", "Authorization", "Proxy-Authorization", "x-api-key",
	"X-Auth-Token", "x-access-token", "private-token", "Cookie", "Set-Cookie", "HOST_KEY", "key", "Key", "monKEY",
	"license_key", "privateKey", "token_type", "password_policy", "keyboard", "primary_key", "name", "value",
}

// property5322Parts adds to #5306's parts the new separators in each
// spelling, escape runs, values that end in an escape, and the names.
func property5322Parts(r *rand.Rand) []string {
	gen := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	parts := property5306Parts(r)
	parts = append(parts, names5322Internal...)
	parts = append(parts,
		`\"`, `\":\"`, `\": \"`, `\" : \"`, `\\\"`, `\\\":\\\"`, `\'`, `\': \'`, `:=`, ` := `, `?=`, ` ?= `, `=\"`,
		`: \"`, `"`, `\`, `\\`, `{`, `}`, `,`, `\"}`, `Bearer `, `Basic `, `sid=`, `; `, `-b `, `--cookie `,
		`curl -d "{`, `export `, `bash -c "`, "[REDACTED]", "[LABEL:email]",
	)
	for i := 0; i < 24; i++ {
		parts = append(parts, gen(alnum, 6+r.IntN(40)), gen(alnum, 6+r.IntN(30))+`\`, gen(alnum, 6+r.IntN(30))+`\\\`,
			gen("abcdefghijklmnopqrstuvwxyz_", 8+r.IntN(20)))
	}
	return parts
}

// mergedInto5294 is the negative control: #5322's rules run inside #5294's
// stage rather than as a stage of their own. In an argument list, the *KEY
// rule then hides `monKEY:=<v>` in the argument pass, the cookie pattern no
// longer matches `-b monKEY:=…` on the joined line, and the record shows the
// `-b monKEY:=` main hid.
var mergedInto5294 = []lateStage{func(s string) string { return stage5322(stage5294(s)) }, stage5306}

// TestLate5322_NeverShowsMoreThanMain is the invariant: on generated inputs,
// at every entry point, with and without data labels, the result never shows
// a character main's record hides. The positive control counts inputs whose
// record changes, so a generator that never reaches the new rules fails; the
// negative control runs the same inputs through mergedInto5294, and the check
// must catch it at least once.
func TestLate5322_NeverShowsMoreThanMain(t *testing.T) {
	r := rand.New(rand.NewPCG(5322, 5306))
	parts := property5322Parts(r)
	eng := labelEngine(t, fixedLabels()...)
	splice := func(max int) string {
		var sb strings.Builder
		for n := 1 + r.IntN(max); n > 0; n-- {
			sb.WriteString(parts[r.IntN(len(parts))])
		}
		return sb.String()
	}
	// Half the texts are built as an assignment in a new spelling, spliced
	// between random parts, so the rules are reached often.
	seps := []string{`\":\"`, `\": \"`, `\\\":\\\"`, `\': \'`, ` := "`, `:=`, ` ?= `, `?=`, `=\"`, `: \"`, `":\"`, `\" : `}
	vals := func() string {
		v := parts[r.IntN(len(parts))]
		switch r.IntN(6) {
		case 0:
			return "Bearer " + v
		case 1:
			return "sid=" + v
		case 2:
			return v + `\"}`
		}
		return v
	}
	text := func() string {
		if r.IntN(2) == 0 {
			return splice(10)
		}
		return splice(3) + names5322Internal[r.IntN(len(names5322Internal))] + seps[r.IntN(len(seps))] + vals() + splice(3)
	}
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
	const texts = 20000
	for i := 0; i < texts; i++ {
		in := text()
		check("Redact", in, before5322Redact(in), Redact(in))
		check("RedactWithLabels", in, before5322RedactWithLabels(in, eng.Spans), RedactWithLabels(in, eng.Spans))
		args := strings.Fields(in)
		if r.IntN(4) == 0 {
			args = []string{splice(3), splice(3), splice(3)}
		}
		ref := line(before5322RedactArgs(args))
		check("RedactArgs", line(args), ref, line(RedactArgs(args)))
		check("RedactArgsWithLabels", line(args), line(before5322RedactArgsWithLabels(args, eng.Spans)),
			line(RedactArgsWithLabels(args, eng.Spans)))
		if showsMore(line(args), ref, line(lateArgsIn(mergedInto5294, redactArgsEarly(args)))) != "" {
			caught++
		}
	}
	keys := []string{"key", "value", "name", "host_key", "HOST_KEY", "license_key", "X-License-Key", "x-api-key",
		"authorization", "password", "token", "note", "command", "body", "headers", "env", "variables", "default",
		"sort_key", "Cookie"}
	keyNames := []string{"STRIPE_KEY", "DB_PASSWORD", "DEPLOY_TOKEN", "X-API-Key", "NODE_ENV", "user_session_preferences",
		"Authorization", "HOST_KEY", "client_secret"}
	var object func(depth int) map[string]interface{}
	object = func(depth int) map[string]interface{} {
		o := map[string]interface{}{}
		for n := 1 + r.IntN(4); n > 0; n-- {
			k := keys[r.IntN(len(keys))]
			switch {
			case depth < 2 && r.IntN(3) == 0:
				o[k] = object(depth + 1)
			case r.IntN(5) == 0:
				o[k] = []interface{}{splice(3), object(depth + 1), splice(2)}
			case k == "key" || k == "name":
				o[k] = keyNames[r.IntN(len(keyNames))]
			default:
				o[k] = splice(4)
			}
		}
		return o
	}
	named := 0
	const objects = 8000
	for i := 0; i < objects; i++ {
		o := object(0)
		ib, _ := json.Marshal(o)
		mb, _ := json.Marshal(before5322RedactArguments(o))
		nb, _ := json.Marshal(RedactArguments(o))
		check("RedactArguments", string(ib), string(mb), string(nb))
		mlb, _ := json.Marshal(before5322RedactArgumentsWithLabels(o, eng.Spans))
		nlb, _ := json.Marshal(RedactArgumentsWithLabels(o, eng.Spans))
		check("RedactArgumentsWithLabels", string(ib), string(mlb), string(nlb))
		sb, _ := json.Marshal(lateObjectIn(lateStages, redactArgumentsEarly(o)))
		if string(sb) != string(nb) {
			named++
		}
	}
	t.Logf("%d texts, %d objects; records that differ from main's: %v; objects the lateNamed walk changed: %d; "+
		"argument lists the merged stage shows more of: %d", texts, objects, changed, named, caught)
	for _, form := range []string{"Redact", "RedactWithLabels", "RedactArgs", "RedactArgsWithLabels", "RedactArguments", "RedactArgumentsWithLabels"} {
		if changed[form] < 300 {
			t.Errorf("%s: only %d generated inputs reach the new rules; the property says little", form, changed[form])
		}
	}
	if named < 100 {
		t.Errorf("only %d generated objects reach the lateNamed walk; the property says little about it", named)
	}
	if caught == 0 {
		t.Errorf("the merged stage never showed more on the generated inputs: the check does not bite here")
	}
}

// TestLate5322_OwnStageIsWhatKeepsTheInvariant is the negative control in
// its smallest form, and the reason #5322's rules are a stage of their own:
// merged into #5294's stage, the record shows the `-b monKEY:=` main hid.
func TestLate5322_OwnStageIsWhatKeepsTheInvariant(t *testing.T) {
	v := cred5306()
	args := []string{"curl", "-b", "monKEY:=" + v, "https://example.com"}
	joined := strings.Join(args, " ")
	ref := strings.Join(before5322RedactArgs(args), " ")
	bad := strings.Join(lateArgsIn(mergedInto5294, redactArgsEarly(args)), " ")
	if showsMore(joined, ref, bad) == "" {
		t.Fatalf("the merged stage was expected to show what main hid\n  main:   %q\n  merged: %q", ref, bad)
	}
	if why := showsMore(joined, ref, strings.Join(RedactArgs(args), " ")); why != "" {
		t.Errorf("RedactArgs %s", why)
	}
}

// late5322Inputs are texts for the parity tests: every rule's shape in each
// separator, the twins' separators, and random splices.
func late5322Inputs() []string {
	v := cred5306()
	var inputs []string
	for _, n := range names5322Internal {
		for _, sep := range []string{`\":\"`, `\": \"`, `\\\":\\\"`, `\': \'`, ` := "`, ` ?= `, `?=`, `=\"`, `:\"`, `=`, `":"`, `: `, `:=`} {
			for _, val := range []string{v, "Bearer " + v[:8], "sid=" + v, v[:7] + `\`, v[:8] + `\\\`, "x"} {
				inputs = append(inputs, `curl -d "{\"`+n+sep+val+`\"}"`, n+sep+val)
			}
		}
	}
	inputs = append(inputs, "", "plain text with nothing in it", `\"`, ":=", "?=", `\'`, "\u212aEY:="+v, "host_\u212aey ?= "+v)
	// A second name of the same rule inside the first one's value, which
	// FindAll passes over: only the classes that take ":", "?" and "=" can
	// hold one.
	inputs = append(inputs, "password ?= abcpassword?="+v, "pwd := xpwd:="+v+" secret?="+v,
		"authorization ?= Bearer abcauthorization?=Bearer "+v, `\"password\":\"`+v+`password:=`+v+`\"`)
	// Names spelt with the runes (?i) folds onto k and s, names that only end
	// like one, and the optional prefixes, before each new separator.
	for _, n := range []string{
		"\u212aey", "HOST_\u212aEY", "\u017fecret", "pa\u017f\u017fword", "aw\u017f_\u017fe\u017f\u017fion_to\u212aen", "coo\u212aie",
		"github_to\u212aen", "private-to\u212aen",
		"x-api-\u212aey", "\u017fet-cookie", "proxy-authorization", "_proxy-authorization", "myproxy-authorization",
		"set-cookie", "xset-cookie", "_token", "mytoken", "-token", "my_token", "ax-api-key", "aprivate-token",
		"private-token", "github_pat", "xgithub_token", "secretkey", "monkey", "turkey",
	} {
		for _, sep := range []string{`\":\"`, ` := "`, `=\"`, ` ?= `} {
			for _, val := range []string{v, "Bearer " + v[:8], "sid=" + v} {
				inputs = append(inputs, n+sep+val, "a "+n+sep+val, `{\"`+n+sep+val+`\"}`)
			}
		}
	}
	r := rand.New(rand.NewPCG(3, 4))
	parts := property5322Parts(r)
	for i := 0; i < 8000; i++ {
		var sb strings.Builder
		for n := 1 + r.IntN(8); n > 0; n-- {
			sb.WriteString(parts[r.IntN(len(parts))])
		}
		inputs = append(inputs, sb.String())
	}
	return inputs
}

// TestLate5322_GateIsSound: hasNewSeparator lets through every text any rule
// can match, and every text the separator alone matches.
func TestLate5322_GateIsSound(t *testing.T) {
	sep := regexp.MustCompile(escapedSeparator)
	passed := 0
	for _, in := range late5322Inputs() {
		gate := hasNewSeparator(in)
		if sep.MatchString(in) && !gate {
			t.Fatalf("the separator matches %q, which the gate refuses", in)
		}
		for _, r := range escapedRules {
			if r.re.MatchString(in) && !gate {
				t.Fatalf("rule %q matches %q, which the gate refuses", r.twin, in)
			}
		}
		if gate {
			passed++
		}
	}
	if passed < 1000 {
		t.Fatalf("only %d inputs pass the gate; the check says little", passed)
	}
}

// TestLate5322_SuffixesCoverEveryName is the scan's completeness, match by
// match: for every match of a rule's plain regexp, the position its name ends
// at is one separatorStarts returns, the name ends with one of the rule's
// suffixes (as (?i) compares), and nameBefore finds the match's start there.
// Every rule is exercised, the Kelvin sign and the long s included.
func TestLate5322_SuffixesCoverEveryName(t *testing.T) {
	inputs := late5322Inputs()
	for _, r := range escapedRules {
		name := regexp.MustCompile(`(?i)^(?:` + r.name + `)`)
		matches, folded := 0, 0
		for _, in := range inputs {
			ends := map[int]bool{}
			for _, e := range separatorStarts(in) {
				ends[e] = true
			}
			for _, loc := range r.re.FindAllStringIndex(in, -1) {
				matches++
				// The name's end: the name pattern anchored at the match, on
				// the text from one character before it, so \b reads as it
				// did.
				lo := max(0, loc[0]-4)
				nl := name.FindStringIndex(in[loc[0]:loc[1]])
				if nl == nil {
					t.Fatalf("rule %q: no name at the start of its match %q", r.twin, in[loc[0]:loc[1]])
				}
				e := loc[0] + nl[1]
				if !ends[e] {
					t.Fatalf("rule %q on %q: the name ends at %d, which separatorStarts does not return", r.twin, in, e)
				}
				covered := false
				for _, suf := range r.suffixes {
					covered = covered || suffixFold(in[:e], suf) >= 0
				}
				if !covered {
					t.Fatalf("rule %q: the name in %q ends with none of %q", r.twin, in[lo:e], r.suffixes)
				}
				if st := r.nameBefore(in, e); st != loc[0] {
					t.Fatalf("rule %q on %q: nameBefore says %d, the match starts at %d", r.twin, in, st, loc[0])
				}
				if strings.ContainsAny(in[loc[0]:e], foldOnly) {
					folded++
				}
			}
		}
		if matches == 0 {
			t.Errorf("no input exercises rule %q", r.twin)
		}
		if folded == 0 && strings.ContainsAny(strings.Join(r.suffixes, ""), "ks") {
			t.Errorf("no input spells rule %q's name with the Kelvin sign or the long s", r.twin)
		}
	}
}

// foldOnly are the runes outside ASCII that (?i) folds onto an ASCII letter.
const foldOnly = "\u212a\u017f"

// TestLate5322_SuffixFold: the scan's suffix test compares as (?i) does and
// counts bytes, the Kelvin sign's three and the long s's two included.
func TestLate5322_SuffixFold(t *testing.T) {
	for _, c := range []struct {
		s, suf string
		want   int
	}{
		{"HOST_KEY", "key", 3},
		{"host_\u212aey", "key", 5},
		{"\u017fecret", "secret", 7},
		{"pa\u017f\u017fword", "password", 10},
		{"x-API-key", "x-api-key", 9},
		{"monkey", "key", 3},
		{"ke", "key", -1},
		{"x_api-key", "x-api-key", -1},
		{"KEY\u212a", "key", -1},
		{"tokens", "token", -1},
		{"", "key", -1},
	} {
		if got := suffixFold(c.s, c.suf); got != c.want {
			t.Errorf("suffixFold(%q, %q) = %d, want %d", c.s, c.suf, got, c.want)
		}
	}
	// The literal shortcut is taken exactly for the names with no boundary
	// and no optional prefix.
	var literal []string
	for _, r := range escapedRules {
		if r.literal {
			literal = append(literal, r.twin)
		}
	}
	if got, want := strings.Join(literal, ", "), "aws, github, api key, authorization bearer, password, KEY"; got != want {
		t.Errorf("literal names: %s, want %s", got, want)
	}
}

// TestLate5322_HideMatchesPlainRegexp: the scan (hide) hides exactly what
// the plain regexp's FindAll and the value test give.
func TestLate5322_HideMatchesPlainRegexp(t *testing.T) {
	changed := 0
	for _, in := range late5322Inputs() {
		for _, r := range escapedRules {
			var b strings.Builder
			pos := 0
			for _, loc := range r.re.FindAllStringSubmatchIndex(in, -1) {
				vs, ve, ok := r.valueSpan(in, loc[2], loc[3])
				if !ok {
					continue
				}
				b.WriteString(in[pos:vs])
				b.WriteString(redactedPlaceholder)
				pos = ve
			}
			b.WriteString(in[pos:])
			if got, want := r.hide(in, separatorStarts(in)), b.String(); got != want {
				t.Fatalf("rule %q on %q\n got %q\nwant %q", r.twin, in, got, want)
			}
			if b.String() != in {
				changed++
			}
		}
	}
	if changed < 500 {
		t.Fatalf("only %d (input, rule) pairs hide anything; the parity says little", changed)
	}
}

// TestLate5322_RulesMirrorTheirTwins: each rule's name and value are its
// twin's, character for character, and every pattern that reads a name and
// a value through the twins' separator has a rule. A change to a twin that is
// not carried here fails this test.
func TestLate5322_RulesMirrorTheirTwins(t *testing.T) {
	const twinSep = `['"]?\s*[=:]\s*['"]?`
	norm := func(s string) string { return strings.ReplaceAll(s, "(?:", "(") }
	var twins []string
	for _, re := range rawSensitivePatterns {
		twins = append(twins, re.String())
	}
	for _, re := range rawLatePatterns {
		twins = append(twins, re.String())
	}
	twins = append(twins, keyValue.String())
	mirrored := map[string]bool{}
	for _, r := range escapedRules {
		found := false
		for _, tw := range twins {
			if strings.Contains(norm(tw), norm(r.name)+twinSep+norm(r.value)) ||
				strings.Contains(norm(tw), norm(r.name)+twinSep+"("+norm(r.value)+")") {
				found = true
				mirrored[tw] = true
			}
		}
		if !found {
			t.Errorf("rule %q (%s ... %s) mirrors no pattern", r.twin, r.name, r.value)
		}
		if r.credential != (r.twin == "KEY") {
			t.Errorf("rule %q: only the *KEY rule's twin uses credentialLike", r.twin)
		}
	}
	for _, tw := range twins {
		if strings.Contains(tw, twinSep) && !mirrored[tw] {
			t.Errorf("pattern %s reads a name and a value and has no rule in escapedRuleSpecs", tw)
		}
	}
	if len(mirrored) != len(escapedRules) {
		t.Errorf("%d rules mirror %d patterns", len(escapedRules), len(mirrored))
	}
}

// TestLate5322_ReadsOnlyNewSeparators: a rule never matches its twin's own
// separator, so where a twin decides, the stage adds nothing, and it matches
// each new spelling.
func TestLate5322_ReadsOnlyNewSeparators(t *testing.T) {
	v := cred5306()
	for _, r := range escapedRules {
		name := map[string]string{"cookie header": "Cookie", "authorization bearer": "Authorization", "authorization any scheme": "Authorization",
			"x- header": "X-API-Key", "private-token": "PRIVATE-TOKEN", "aws": "aws_session_token", "github": "github_token",
			"api key": "api_key", "token": "token", "password": "password", "KEY": "HOST_KEY"}[r.twin]
		val := v
		switch r.twin {
		case "cookie header":
			val = "sid=" + v
		case "authorization bearer":
			val = "Bearer " + v
		}
		for _, sep := range []string{"=", " = ", ": ", `":"`, `": "`, `'='`, `='`, `="`} {
			if in := name + sep + val; r.re.MatchString(in) {
				t.Errorf("rule %q matches its twin's separator in %q", r.twin, in)
			}
		}
		for _, sep := range []string{`\":\"`, `\" : \"`, `\\\":\\\"`, `\':\'`, ` := "`, `:= `, ` ?= `, `?=`, `=\"`, `: \"`, `":\"`} {
			if in := name + sep + val; !r.re.MatchString(in) {
				t.Errorf("rule %q does not match %q", r.twin, in)
			}
		}
	}
}

// TestLate5322_SizeCap: the stage and the lateNamed walk run only where the
// other late stages do, so above lateMaxBytes the record is the early stage's.
func TestLate5322_SizeCap(t *testing.T) {
	v := cred5306()
	line := `curl -d "{\"host_key\":\"` + v + `\"}"`
	pad := func(n int) string { return strings.Repeat("x ", n/2) }
	under := line + " # " + pad(lateMaxBytes-len(line)-8)
	if out := Redact(under); showsRun(out, v, 12) {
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
	small := map[string]interface{}{"key": "HOST_KEY", "value": v, "content": pad(1024)}
	if sb, _ := json.Marshal(RedactArguments(small)); strings.Contains(string(sb), v) {
		t.Errorf("under the cap RedactArguments must hide the named value: %s", sb)
	}
	big := map[string]interface{}{"key": "HOST_KEY", "value": v, "content": pad(lateMaxBytes + 64)}
	eb, _ := json.Marshal(redactArgumentsEarly(big))
	fb, _ := json.Marshal(RedactArguments(big))
	if string(eb) != string(fb) {
		t.Errorf("over the cap RedactArguments must equal the early stage")
	}
}

// TestLate5322_NamedWalkLeavesInputAlone: lateNamed builds new maps and
// slices; the caller's arguments are never modified.
func TestLate5322_NamedWalkLeavesInputAlone(t *testing.T) {
	v := cred5306()
	in := map[string]interface{}{
		"variables": []interface{}{map[string]interface{}{"key": "HOST_KEY", "value": v}},
		"host_key":  map[string]interface{}{"value": v, "older": []interface{}{v}},
	}
	before, _ := json.Marshal(in)
	out, _ := json.Marshal(RedactArguments(in))
	after, _ := json.Marshal(in)
	if string(before) != string(after) {
		t.Fatalf("RedactArguments modified its input:\n before %s\n after  %s", before, after)
	}
	if strings.Contains(string(out), v[:12]) {
		t.Errorf("RedactArguments = %s", out)
	}
}
