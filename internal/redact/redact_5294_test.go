package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// Synthetic secrets, built at run time so no token-shaped literal sits in the
// source for a scanner (or AgentShield's own hook) to read.
func jwt5294() string {
	return "ey" + "J" + strings.Repeat("hbGciOiJSUzI1NiIs", 3) + "." +
		"ey" + "J" + strings.Repeat("leHAiOjE3ODMwMDY3", 6) + "." +
		strings.Repeat("LIQnUz6hCy8btebU", 12)
}

// jwe5294 is a five-segment token: the shape the first fix hid three segments
// of and then showed the last two.
func jwe5294() string {
	return jwt5294() + "." + strings.Repeat("Ct9xQwErTyUiOp", 4) + "." + strings.Repeat("Tg7AsDfGhJkL", 3)
}

// showsRun reports whether out holds any n-byte run of secret.
func showsRun(out, secret string, n int) bool {
	for i := 0; i+n <= len(secret); i++ {
		if strings.Contains(out, secret[i:i+n]) {
			return true
		}
	}
	return false
}

// TestRedact_AuthHeaderAnyScheme_5294: a token that is the whole value of an
// auth header was recorded in plain text, because the Authorization pattern
// asked for the word "bearer" first. Found in a pilot's audit record.
func TestRedact_AuthHeaderAnyScheme_5294(t *testing.T) {
	jwt := jwt5294()
	opaque := strings.Repeat("k9Zq", 8) // 32 credential characters, not a JWT
	cases := []struct{ name, cmd, secret string }{
		{"bare JWT, single quotes", "curl -s https://api.example.com/x -H 'authorization: " + jwt + "'", jwt},
		{"bare JWT, double quotes", "curl -s https://api.example.com/x -H \"Authorization: " + jwt + "\"", jwt},
		{"bare JWT, no space", "curl -H 'Authorization:" + jwt + "' https://api.example.com", jwt},
		{"bare opaque token", "curl -H 'authorization: " + opaque + "' https://api.example.com", opaque},
		{"Basic", "curl -H 'Authorization: Basic " + opaque + "' https://api.example.com", opaque},
		{"Token", "curl -H 'Authorization: Token " + opaque + "' https://api.example.com", opaque},
		{"SSWS", "curl -H 'Authorization: SSWS " + opaque + "' https://api.example.com", opaque},
		{"ApiKey", "curl -H 'Authorization: ApiKey " + opaque + "' https://api.example.com", opaque},
		{"Splunk", "curl -H 'Authorization: Splunk " + opaque + "' https://api.example.com", opaque},
		{"OAuth", "curl -H 'Authorization: OAuth " + opaque + "' https://api.example.com", opaque},
		{"DPoP", "curl -H 'Authorization: DPoP " + opaque + "' https://api.example.com", opaque},
		{"proxy-authorization", "curl -H 'Proxy-Authorization: " + opaque + "' https://api.example.com", opaque},
		{"environment spelling", "HTTP_AUTHORIZATION=" + opaque + " ./run.sh", opaque},
		{"flag spelling", "tool --authorization " + opaque + " sync", opaque},
		{"x-api-key header", "curl -H 'X-API-Key: " + opaque + "' https://api.example.com", opaque},
		{"x-auth-token header", "curl -H 'x-auth-token: " + opaque + "' https://api.example.com", opaque},
		{"private-token header", "curl -H 'PRIVATE-TOKEN: " + opaque + "' https://gitlab.example.com/api", opaque},
		{"JSON header map", `{"headers":{"authorization":"` + opaque + `"}}`, opaque},
		{"JWT in a query string", "curl 'https://api.example.com/cb?id_token=" + jwt + "&x=1'", jwt},
		{"JWT written to a file", "printf '%s' " + jwt + " > /tmp/t", jwt},
		{"bare five-segment token", "printf '%s' " + jwe5294() + " > /tmp/t", jwe5294()},
	}
	for _, c := range cases {
		for name, out := range map[string]string{
			"Redact":     Redact(c.cmd),
			"RedactArgs": strings.Join(RedactArgs(strings.Fields(c.cmd)), " "),
		} {
			if showsRun(out, c.secret, 12) {
				t.Errorf("%s via %s: 12+ characters of the secret survive: %q", c.name, name, out)
			}
		}
	}
}

// TestRedact_CookieValue_5294: a long cookie value after curl -b/--cookie or
// in a Cookie header was recorded in plain text.
func TestRedact_CookieValue_5294(t *testing.T) {
	val := strings.Repeat("cYG1OoHwRs3pFs9W", 14)
	short := strings.Repeat("s3Ss", 6) // 24 characters
	cases := []struct{ name, cmd, secret string }{
		{"curl -b", "curl -s https://example.com/x -b 'cf_clearance=" + val + "'", val},
		{"curl -b, no quotes", "curl -b sid=" + short + " https://example.com", short},
		{"curl --cookie", "curl --cookie \"sid=" + short + "\" https://example.com", short},
		{"Cookie header", "curl -H 'Cookie: sid=" + short + "' https://example.com", short},
		{"Set-Cookie in a file write", "printf 'Set-Cookie: sid=" + short + "; Path=/' > /tmp/h", short},
		{"long cookie last", "curl -b 'theme=dark; sid=" + short + "' https://example.com", short},
		{"long cookie first", "curl -b 'sid=" + short + "; theme=dark' https://example.com", short},
		{"long cookie in the middle", "curl -b 'a=1; sid=" + short + "; theme=dark' https://example.com", short},
	}
	for _, c := range cases {
		for name, out := range map[string]string{
			"Redact":     Redact(c.cmd),
			"RedactArgs": strings.Join(RedactArgs(strings.Fields(c.cmd)), " "),
		} {
			if showsRun(out, c.secret, 12) {
				t.Errorf("%s via %s: 12+ characters of the secret survive: %q", c.name, name, out)
			}
		}
	}
}

// TestRedact_5294ToolCallArguments: the same shapes as a tool call's arguments,
// where the header name is a JSON key.
func TestRedact_5294ToolCallArguments(t *testing.T) {
	opaque := strings.Repeat("k9Zq", 8)
	short := strings.Repeat("s3Ss", 6)
	cases := []struct {
		name   string
		args   map[string]interface{}
		secret string
	}{
		{"authorization key", map[string]interface{}{"headers": map[string]interface{}{"authorization": opaque}}, opaque},
		{"Authorization with a scheme", map[string]interface{}{"headers": map[string]interface{}{"Authorization": "SSWS " + opaque}}, opaque},
		{"cookie key", map[string]interface{}{"headers": map[string]interface{}{"Cookie": "sid=" + short}}, short},
		{"name/value pair", map[string]interface{}{"name": "Authorization", "value": opaque}, opaque},
		{"headers as a list", map[string]interface{}{"x-api-key": []interface{}{opaque}}, opaque},
		{"JWT under an ordinary key", map[string]interface{}{"note": jwt5294()}, jwt5294()},
	}
	for _, c := range cases {
		b, _ := json.Marshal(RedactArguments(c.args))
		if showsRun(string(b), c.secret, 12) {
			t.Errorf("%s: 12+ characters of the secret survive: %s", c.name, b)
		}
	}
}

// TestRedact_5294LeavesProseAndFilesReadable is the control: the late patterns
// must not eat text that carries no credential, or a record stops saying what
// the command did.
func TestRedact_5294LeavesProseAndFilesReadable(t *testing.T) {
	for _, in := range []string{
		"curl -b cookies.txt https://example.com",
		"curl --cookie-jar jar.txt https://example.com",
		"curl -b 'theme=dark; lang=en' https://example.com",
		"echo 'authorization: required for every route'",
		"grep -n 'Authorization' internal/server/auth.go",
		"echo 'the header is x-api-key: <your key>'",
		"jq '.eyJ' file.json",
		"document.cookie = 'theme=dark'",
		"git commit -m 'docs: explain the Authorization header'",
		"mvn -B -Dmaven.repo.local=/Users/dev/work/project/.m2/repository clean install",
		"make -B CFLAGS=-O2-with-a-rather-long-value-here all",
		"rsync -b --backup-dir=/var/backups/project/2026-12-08/full src/ dst/",
		"hugo -b https://example.com/a/rather/long/base/path/ --minify",
		"git checkout -b feature/a-rather-long-branch-name-for-this",
	} {
		if out := Redact(in); out != in {
			t.Errorf("Redact changed a line with no credential:\n  in:  %q\n  out: %q", in, out)
		}
		if out := strings.Join(RedactArgs(strings.Fields(in)), " "); out != strings.Join(strings.Fields(in), " ") {
			t.Errorf("RedactArgs changed a line with no credential:\n  in:  %q\n  out: %q", in, out)
		}
	}
}

// TestLate_NeverShowsMoreThanEarly: the late stage runs on the early stage's
// output, so the result holds no run of the input that the early stage hid.
// The inputs are the shapes whose first fix failed exactly this (a key
// pattern stopped by a placeholder a new pattern had put inside its value).
func TestLate_NeverShowsMoreThanEarly(t *testing.T) {
	jwe := jwe5294()
	pw := "admin:Zq9" + "!x7#Lm2$Vb"
	lines := []string{
		`curl -d '{"access_token": "` + jwe + `", "x": 1}' https://api.example.com`,
		"printf 'token: " + jwe + "'",
		`echo "Bearer ` + jwe + `"`,
		"curl -H 'authorization: Bearer " + jwe + "' https://api.example.com",
		"export API_KEY=" + jwe,
		"psql \"postgres://appuser:" + "t" + "esterZq9x" + "@localhost:5432/db\" -c 'select 1'",
		"curl -u admin:" + "hunter" + "2222 https://example.com",
	}
	for _, in := range lines {
		for name, pair := range map[string][2]string{
			"Redact":     {redactEarly(in), Redact(in)},
			"RedactArgs": {strings.Join(redactArgsEarly(strings.Fields(in)), " "), strings.Join(RedactArgs(strings.Fields(in)), " ")},
		} {
			early, final := pair[0], pair[1]
			for i := 0; i+12 <= len(in); i++ {
				w := in[i : i+12]
				if !strings.Contains(early, w) && strings.Contains(final, w) {
					t.Errorf("%s shows %q, which the early stage hid, in %q", name, w, final)
					break
				}
			}
		}
	}
	objects := []map[string]interface{}{
		{"token": map[string]interface{}{"value": jwe}},
		{"password": map[string]interface{}{"authorization": map[string]interface{}{"credentials": pw}}},
		{"secret": map[string]interface{}{"cookie": map[string]interface{}{"v": pw}}},
		{"headers": map[string]interface{}{"authorization": "Bearer " + jwe}},
	}
	for _, o := range objects {
		eb, _ := json.Marshal(redactArgumentsEarly(o))
		fb, _ := json.Marshal(RedactArguments(o))
		ib, _ := json.Marshal(o)
		early, final, in := string(eb), string(fb), string(ib)
		for i := 0; i+12 <= len(in); i++ {
			w := in[i : i+12]
			if !strings.Contains(early, w) && strings.Contains(final, w) {
				t.Errorf("RedactArguments shows %q, which the early stage hid: %s", w, final)
				break
			}
		}
		for _, secret := range []string{jwe, pw} {
			if strings.Contains(in, secret) && showsRun(final, secret, 12) {
				t.Errorf("RedactArguments leaves 12+ characters of a secret: %s", final)
			}
		}
	}
}

// TestLate_PrescanMatchesPlainRegexp holds each late pattern's prescanned
// matcher to its plain regexp: a wrong required literal would switch the
// pattern off without an error.
func TestLate_PrescanMatchesPlainRegexp(t *testing.T) {
	opaque := strings.Repeat("k9Zq", 8)
	short := strings.Repeat("s3Ss", 6)
	inputs := []string{
		"curl -H 'authorization: " + opaque + "' https://api.example.com",
		"curl -H 'AUTHORIZATION: ssws " + opaque + "' https://api.example.com",
		"tool --Authorization " + opaque,
		"curl -H 'X-Api-Key: " + opaque + "'",
		"curl -H 'Private-Token: " + opaque + "'",
		"note " + jwt5294(),
		"curl -b sid=" + short + " https://example.com",
		"curl --cookie 'a=1; sid=" + short + "' https://example.com",
		"curl -H 'COOKIE: sid=" + short + "'",
		"printf 'Set-Cookie: sid=" + short + "'",
		"mvn -B -Dx=" + opaque,
		"plain text with nothing in it",
		"",
	}
	if len(latePatterns) != len(rawLatePatterns) {
		t.Fatalf("%d matchers for %d patterns", len(latePatterns), len(rawLatePatterns))
	}
	matched := make([]bool, len(rawLatePatterns))
	for i, re := range rawLatePatterns {
		for _, in := range inputs {
			want := re.ReplaceAllString(in, redactedPlaceholder)
			if got := latePatterns[i].ReplaceAllString(in, redactedPlaceholder); got != want {
				t.Errorf("pattern %d (%s): prescanned %q, plain %q", i, re, got, want)
			}
			if want != in {
				matched[i] = true
			}
		}
	}
	for i, ok := range matched {
		if !ok {
			t.Errorf("no input exercises late pattern %d (%s)", i, rawLatePatterns[i])
		}
	}
}

// TestLate_SizeCap: above lateMaxBytes the late stage does not run and the
// result is the early stage's, so the late stage's cost is bounded whatever
// the size of the call (the hook budget reserves time for the record's
// redaction). Just under the cap it runs.
func TestLate_SizeCap(t *testing.T) {
	opaque := strings.Repeat("k9Zq", 8)
	secret := "curl -H 'authorization: " + opaque + "' https://api.example.com"
	pad := func(n int) string { return strings.Repeat("x ", n/2) }

	under := secret + " # " + pad(lateMaxBytes-len(secret)-8)
	if len(under) > lateMaxBytes {
		t.Fatalf("the under-cap input is %d bytes, over the cap", len(under))
	}
	if out := Redact(under); showsRun(out, opaque, 12) {
		t.Errorf("under the cap the late stage must run: the secret survives")
	}

	over := secret + " # " + pad(lateMaxBytes+64)
	if got, want := Redact(over), redactEarly(over); got != want {
		t.Errorf("over the cap Redact must equal the early stage")
	}
	args := strings.Fields(over)
	if got, want := strings.Join(RedactArgs(args), " "), strings.Join(redactArgsEarly(args), " "); got != want {
		t.Errorf("over the cap RedactArgs must equal the early stage")
	}
	big := map[string]interface{}{"headers": map[string]interface{}{"authorization": opaque}, "content": pad(lateMaxBytes + 64)}
	eb, _ := json.Marshal(redactArgumentsEarly(big))
	fb, _ := json.Marshal(RedactArguments(big))
	if string(eb) != string(fb) {
		t.Errorf("over the cap RedactArguments must equal the early stage")
	}
	small := map[string]interface{}{"headers": map[string]interface{}{"authorization": opaque}, "content": pad(1024)}
	sb, _ := json.Marshal(RedactArguments(small))
	if showsRun(string(sb), opaque, 12) {
		t.Errorf("under the cap RedactArguments must hide the header value: %s", sb)
	}
}
