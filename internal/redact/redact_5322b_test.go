package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// #5322, the second part: camelCase *Token names (accessToken) were read by no
// name pattern in any spelling; PowerShell's quotes in a double-quoted body
// hid the value from every name pattern; and a tool call's Key/Value or
// Name/Value fields were not read together. These tests use the public
// functions only, so each runs on main as written: the rows that ask for a
// redaction fail there, the controls and readable rows pass there. Values are
// made up (cred5322) and credential assignments are joined from parts (j).

// camelNames5322 are camelCase names that end in Token.
var camelNames5322 = []string{
	"accessToken", "refreshToken", "idToken", "authToken", "sessionToken", "githubAccessToken",
	"AccessToken", "IDToken", "oauth2Token", "_authToken", "nextPageToken",
}

// camelShapes5322 are the spellings main reads the snake_case names in: its
// plain separators, and those #5325 added (shapes5322).
func camelShapes5322(name, value string) map[string]string {
	out := shapes5322(name, value)
	for shape, in := range twins5322(name, value) {
		out[shape] = in
	}
	for shape, in := range map[string]string{
		"JS object":    j(`node -e "login({`, name, `: '`, value, `'})"`),
		"unquoted":     j(name, `=`, value, ` ./run.sh`),
		"flag":         j(`tool --`, name, `=`, value, ` sync`),
		"query string": j(`curl 'https://api.example.com/cb?a=1&`, name, `=`, value, `&b=2'`),
		"header":       j(`curl -H 'X-`, name, `: `, value, `' https://api.example.com`),
		"npmrc":        j(`echo "//registry.example.com/:`, name, `=`, value, `" >> .npmrc`),
	} {
		out[shape] = in
	}
	return out
}

// powerShellShapes5322 are assignments in PowerShell's quotes: a backtick
// before the quote, the quote doubled, and the first as bash passes it on.
func powerShellShapes5322(name, value string) map[string]string {
	bq, inBash := "`\"", "\\`\\\""
	body := func(q string) string { return j(`{`, q, name, q, `:`, q, value, q, `}`) }
	return map[string]string{
		"backtick":                 j(`Invoke-RestMethod $u -Method Post -Body "`, body(bq), `"`),
		"backtick, spaces":         j(`$b = "{`, bq, name, bq, ` : `, bq, value, bq, `, `, bq, `n`, bq, `: 1}"`),
		"backtick, in bash":        j(`pwsh -Command "Invoke-RestMethod \$u -Body \"`, body(inBash), `\""`),
		"doubled":                  j(`$b = "`, body(`""`), `"`),
		"doubled single":           j(`$b = '`, body(`''`), `'`),
		"backtick opens the value": j(`cmd /c "set `, name, `=`, bq, value, bq, `"`),
		"doubled opens the value":  j(`$s = "`, name, ` = ""`, value, `"""`),
		"doubled closes the name":  j(`$s = """`, name, `"": `, value, `"`),
		"backtick, :=":             j(`$s = "`, name, ` := `, bq, value, bq, `"`),
	}
}

// TestRedact_CamelTokenNames_5322: the value is hidden at every entry point,
// for every name, in every spelling; the name stays in the record.
func TestRedact_CamelTokenNames_5322(t *testing.T) {
	for _, name := range camelNames5322 {
		for _, value := range []string{cred5322(24), cred5322(12)} {
			for _, shapes := range []map[string]string{camelShapes5322(name, value), powerShellShapes5322(name, value)} {
				for shape, cmd := range shapes {
					checkHiddenN(t, name+"/"+shape, cmd, value)
					if out := Redact(cmd); !strings.Contains(out, name) {
						t.Errorf("%s/%s: the name is gone from the record: %q", name, shape, out)
					}
				}
			}
		}
	}
	// Only the value goes.
	v := cred5322(24)
	if got, want := Redact(j(`f({accessToken: '`, v, `', user: 'bob'})`)), `f({accessToken: '[REDACTED]', user: 'bob'})`; got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
	if got, want := Redact(j("{`\"accessToken`\":`\"", v, "`\",`\"n`\":1}")), "{`\"accessToken`\":`\"[REDACTED]`\",`\"n`\":1}"; got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
}

// TestRedact_CamelTokenValues_5322: values a token has that are not mixed
// letters and digits throughout.
func TestRedact_CamelTokenValues_5322(t *testing.T) {
	for name, v := range map[string]string{
		"dotted":                   "ya29" + ".a0Af" + cred5322(20) + "-" + cred5322(8),
		"base64":                   cred5322(10) + "+/" + cred5322(10) + "==",
		"base64, slash first":      "/" + cred5322(22) + "=",
		"lowercase hex":            strings.Repeat("0a9f", 10),
		"mixed case, no digit":     strings.Repeat("aBQd", 6),
		"one digit":                "Qzk" + strings.Repeat("w", 9) + "7",
		"uppercase and digits":     strings.Repeat("AB12", 4),
		"two digits, not a member": "correcthorse42",
	} {
		for shape, cmd := range map[string]string{
			"assignment": j(`accessToken=`, v, ` ./run.sh`),
			"JSON":       j(`curl -d '{"accessToken":"`, v, `"}' https://api.example.com`),
		} {
			checkHidden(t, name+"/"+shape, cmd, v)
		}
	}
}

// TestRedact_CamelTokenMinimumIsTheTwins_5322: the length test is that of
// access_token: 11 characters stay, 12 go.
func TestRedact_CamelTokenMinimumIsTheTwins_5322(t *testing.T) {
	for _, n := range []int{11, 12} {
		v := cred5322(n)
		for _, name := range []string{"accessToken", "access_token"} {
			if shown := strings.Contains(Redact(j(name, `=`, v)), v); shown != (n < 12) {
				t.Errorf("%s, %d characters: shown %v", name, n, shown)
			}
		}
	}
}

// TestRedact_CamelTokenLeavesCodeReadable_5322: source text that names a token
// and gives no credential stays byte for byte what main records (each row is
// unchanged on main too).
func TestRedact_CamelTokenLeavesCodeReadable_5322(t *testing.T) {
	bq := "`\""
	lines := []string{
		`{"maxTokens": 4096, "temperature": 0.2}`,
		`maxTokens: 4096`,
		`const tokenCount = 123456789012;`,
		`tokenCount=123456789012 inputTokens=123456789012`,
		`idToken string`,
		"type Session struct {\n\tAccessToken string\n\tIDToken  string `json:\"idToken,omitempty\"`\n}",
		`func getAccessToken(ctx context.Context) (string, error) {`,
		`interface Auth { accessToken: string; refreshToken?: string; idToken: string | undefined }`,
		`import { getAccessToken, refreshToken as renew } from './auth/refreshTokenStore'`,
		`from auth import accessToken, refreshToken`,
		j(`login({ accessToken`, `: accessToken, refreshToken`, `: refreshToken })`),
		j(`accessToken`, `=$TOKEN ./run.sh`),
		j(`accessToken`, `="$ACCESS_TOKEN_2" ./run.sh`),
		j(`accessToken`, `="${ACCESS_TOKEN}" ./run.sh`),
		j(`accessToken`, `: process.env.X`),
		j(`accessToken`, `: process.env.GITHUB_ACCESS_TOKEN,`),
		j(`accessToken`, `: process.env.OAUTH2_TOKEN,`),
		j(`const accessToken`, ` = response.data.accessToken;`),
		j(`accessToken`, ` = cfg.auth0.sessionToken`),
		j(`accessToken`, ` = oauth2AccessToken`),
		j(`exports.nextJSXTagToken`, ` = nextJSXTagToken;`),
		j(`accessToken`, ` := os.Getenv("ACCESS_TOKEN")`),
		j(`accessToken`, `, err := fetchTokenV2(ctx)`),
		j(`accessToken`, ` = fetchTokenV2(ctx)`),
		j(`accessToken`, ` = await getTokenSilently()`),
		j(`accessToken`, ` == expectedAccessToken`),
		j(`if (accessToken`, ` === undefined || accessToken`, `=="") {`),
		j(`nextPageToken`, `: response.nextPageToken`),
		j(`nextPageToken`, `=refreshTokenValue`),
		j(`csrfToken`, `: document.querySelector('meta[name=csrf-token]').content`),
		j(`csrfToken`, `: "X-CSRF-Token"`),
		j(`cancellationToken`, `: CancellationToken`),
		j(`CancellationToken cancellationToken`, ` = default)`),
		j(`jsonToken`, ` = JsonToken.START_OBJECT`),
		j(`accessToken`, `: "<your access token>"`),
		j(`accessToken`, `: "your-access-token-here"`),
		j(`accessToken`, `: "Authentication token for the API"`),
		j(`accessToken`, `=secrets/Prod/DeployToken`),
		j(`accessToken`, `=/run/secrets/access_token`),
		j(`accessToken`, `=~/.config/app/token2`),
		j(`accessToken`, `='',user=options.userName2`),
		j(`accessToken`, `: "",userName:options.userName2`),
		j(`accessToken`, `=""+options.read2(x)`),
		j(`connect(password`, `='',user=options.name)`),
		j(`{password`, `:"",username:options.name}`),
		j(`password`, `=""+readPassword()`),
		j(`$b = "{`, bq, `name`, bq, `:`, bq, `value`, bq, `,`, bq, `type`, bq, `:`, bq, `token`, bq, `}"`),
		j(`$b = "{`, bq, `accessToken`, bq, `:`, bq, `$token`, bq, `}"`),
		j(`$b = "{""key"":""user_session_preferences"",""password"":"""",""n"":1}"`),
		"echo '`token`: the `refresh` value, `password`: ask'",
	}
	labels := labels5306(t)
	for _, in := range lines {
		if out := Redact(in); out != in {
			t.Errorf("Redact changed a line with no credential:\n  in:  %q\n  out: %q", in, out)
		}
		fields := strings.Fields(in)
		if out := strings.Join(RedactArgs(fields), " "); out != strings.Join(fields, " ") {
			t.Errorf("RedactArgs changed a line with no credential:\n  in:  %q\n  out: %q", in, out)
		}
		if out := RedactWithLabels(in, labels); strings.Contains(out, redactedPlaceholder) {
			t.Errorf("RedactWithLabels hid text in a line with no credential:\n  in:  %q\n  out: %q", in, out)
		}
		args := map[string]interface{}{"command": in}
		b, _ := json.Marshal(args)
		if o, _ := json.Marshal(RedactArguments(args)); string(o) != string(b) {
			t.Errorf("RedactArguments changed a command with no credential:\n  in:  %s\n  out: %s", b, o)
		}
	}
}

// TestRedact_CamelTokenHidesByDecision_5322 pins values that may be no
// credential and go anyway, as the same value after the snake_case name does
// on main: a cursor, a UUID, an identifier with a digit that is neither a
// member nor a call.
func TestRedact_CamelTokenHidesByDecision_5322(t *testing.T) {
	for _, c := range []struct{ camel, snake, value string }{
		{"nextPageToken", "next_page_token", "CAUQAA" + "9876543210"},
		{"idempotencyToken", "idempotency_token", "6f1c2a9e-4b7d-4e3a-9c5f-1a2b3c4d5e6f"},
		{"accessToken", "access_token", "auth0AccessTokenValue"},
	} {
		for _, name := range []string{c.camel, c.snake} {
			if out := Redact(j(name, `: `, c.value)); strings.Contains(out, c.value) {
				t.Errorf("%q: the decision is to hide this value", out)
			}
		}
	}
}

// TestRedact_CamelTokenGapsPinned_5322 pins what stays in clear, so closing a
// gap is a decision: a flag and its value as two words, which main does not
// read for access_token either; and a value of lowercase letters alone, which
// cannot be told from an identifier (access_token hides it).
func TestRedact_CamelTokenGapsPinned_5322(t *testing.T) {
	v := cred5322(24)
	for _, name := range []string{"accessToken", "access-token"} {
		if in := j(`tool --`, name, ` `, v); Redact(in) != in {
			t.Errorf("--%s <value> is now read: %q; update the comment on camelToken", name, Redact(in))
		}
	}
	if in := j(`accessToken=`, strings.Repeat("qzkw", 5)); Redact(in) != in {
		t.Errorf("a lowercase value is now hidden: %q; update the comment on camelToken", Redact(in))
	}
}

// TestRedact_PowerShellQuotes_5322: every name-based pattern's value in
// PowerShell's quotes is hidden at every entry point, and the name stays.
func TestRedact_PowerShellQuotes_5322(t *testing.T) {
	for _, n := range names5322() {
		for shape, cmd := range powerShellShapes5322(n.name, n.value) {
			label := n.family + "/" + n.name + "/" + shape
			checkHiddenN(t, label, cmd, n.secret)
			if out := Redact(cmd); !strings.Contains(out, n.name) {
				t.Errorf("%s: the name is gone from the record: %q", label, out)
			}
		}
	}
	// The escape that closes the value is not value: 7 characters stay, 8 go.
	for _, n := range []int{7, 8} {
		v := cred5322(n)
		in := j("{`\"password`\":`\"", v, "`\"}")
		if shown := strings.Contains(Redact(in), v); shown != (n < 8) {
			t.Errorf("a password of %d characters: shown %v", n, shown)
		}
	}
	// The *KEY rule keeps its credential test.
	if in := j("{`\"cache_key`\":`\"", "user_session_preferences", "`\"}"); Redact(in) != in {
		t.Errorf("a *KEY value that is not credential-like was hidden: %q", Redact(in))
	}
}

// TestRedact_NamedToolCallFields_5322: a tool call that names a value in a
// sibling field spelt Key or Name, or in a camelCase *Token key.
func TestRedact_NamedToolCallFields_5322(t *testing.T) {
	type obj = map[string]interface{}
	v, long, pw := cred5322(24), cred5322(40), cred5322(12)
	for name, c := range map[string]struct {
		args   obj
		secret string
	}{
		"Key/Value, password":     {obj{"Key": "DB_PASSWORD", "Value": pw}, pw},
		"Name/Value, token":       {obj{"Name": "DEPLOY_TOKEN", "Value": v}, v},
		"Name/Value, *KEY":        {obj{"Name": "STRIPE_KEY", "Value": long, "Overwrite": true}, long},
		"Name/value mixed":        {obj{"Name": "client_secret", "value": pw}, pw},
		"name/Value mixed":        {obj{"name": "DEPLOY_TOKEN", "Value": v}, v},
		"key/Value mixed":         {obj{"key": "X-API-Key", "Value": v}, v},
		"in a list":               {obj{"Environment": []interface{}{obj{"Name": "MODE", "Value": "prod"}, obj{"Name": "HOST_KEY", "Value": long}}}, long},
		"key/value, camel":        {obj{"key": "accessToken", "value": v}, v},
		"name/value, camel":       {obj{"name": "refreshToken", "value": v}, v},
		"Name/Value, camel":       {obj{"Name": "githubAccessToken", "Value": v}, v},
		"camel key":               {obj{"accessToken": v}, v},
		"camel key, list":         {obj{"headers": obj{"sessionToken": []interface{}{v}}}, v},
		"camel parent":            {obj{"accessToken": obj{"value": v}}, v},
		"camel parent, list":      {obj{"idToken": obj{"previous": []interface{}{v}}}, v},
		"camel parent, two up":    {obj{"refreshToken": obj{"data": obj{"raw": v}}}, v},
		"camel under a *KEY key":  {obj{"host_key": obj{"accessToken": obj{"value": v}}}, v},
		"camel parent, in a list": {obj{"accessToken": []interface{}{obj{"value": v}}}, v},
	} {
		checkArgumentsHidden(t, name, c.args, c.secret)
	}
	t.Run("whole value, name kept", func(t *testing.T) {
		out := RedactArguments(obj{"Key": "DB_PASSWORD", "Value": "two words " + pw})
		if out["Key"] != "DB_PASSWORD" || out["Value"] != "two words "+pw {
			t.Errorf("a value whose first word is short stays, as after password=: %v", out)
		}
		out = RedactArguments(obj{"Key": "DB_PASSWORD", "Value": pw + " two words"})
		if out["Key"] != "DB_PASSWORD" || out["Value"] != redactedPlaceholder {
			t.Errorf("RedactArguments = %v", out)
		}
	})
	// The nearer camelCase key does not take the *KEY key's place: main hides
	// this identifier by the *KEY rule.
	t.Run("a *KEY key further up still counts", func(t *testing.T) {
		out, _ := json.Marshal(RedactArguments(obj{"host_key": obj{"accessToken": obj{"field": "createdAtDescendingOrder"}}}))
		if strings.Contains(string(out), "createdAtDescendingOrder") {
			t.Errorf("shows what main hides: %s", out)
		}
	})
	t.Run("readable", func(t *testing.T) {
		for _, args := range []obj{
			{"Key": "NODE_ENV", "Value": "production"},
			{"Key": "CostCenter", "Value": "platform-engineering-1234"},
			{"Name": "PRIMARY_KEY", "Value": "id"},
			{"Name": "token", "Value": "Enter your token here"},
			{"Name": "DATABASE_URL", "Value": "postgres://db.internal:5432/app"},
			{"Bucket": "reports", "Key": "quarterly/summary-q4.pdf", "Value": "uploaded"},
			{"Key": obj{"id": "42"}, "Value": 7.0},
			{"Name": "", "Value": "production-cluster-01"},
			{"key": "accessToken", "value": "$ACCESS_TOKEN"},
			{"accessToken": obj{"type": "string", "description": "Authentication token of the caller"}},
			{"accessToken": obj{"$ref": "config.auth.accessToken"}, "maxTokens": 4096.0},
			{"nextPageToken": ""},
		} {
			b, _ := json.Marshal(args)
			if o, _ := json.Marshal(RedactArguments(args)); string(o) != string(b) {
				t.Errorf("RedactArguments changed arguments with no credential:\n  in:  %s\n  out: %s", b, o)
			}
		}
	})
}

// TestRedact_OwedRows_5322 are the rows #5322 lists as owed for #5321's
// behaviour (they pass on main): a Cloudflare token body at its minimum, a
// temporary access key id with no digit, a path under ~, a base64 value with
// "/" or "+" at its start, a newline before the separator.
func TestRedact_OwedRows_5322(t *testing.T) {
	v := cred5322(24)
	for _, n := range []int{19, 20} {
		body := cred5322(n)
		if shown := strings.Contains(Redact("echo cf"+"ut_"+body), body); shown != (n < 20) {
			t.Errorf("a Cloudflare token body of %d characters: shown %v", n, shown)
		}
	}
	checkHidden(t, "temporary key id, no digit", "echo AS"+"IA"+strings.Repeat("QZKW", 4), strings.Repeat("QZKW", 4))
	checkHidden(t, "base64, slash first", "HOST_KEY=/"+v, v)
	checkHidden(t, "base64, plus first", "HOST_KEY=+"+v, v)
	checkHidden(t, "newline before the separator", "HOST_KEY\n= "+v, v)
	checkHidden(t, "newline before the separator, camel", "accessToken\n= "+v, v)
	if in := "HOST_KEY=~/keys/Host2/ed25519Private"; Redact(in) != in {
		t.Errorf("a path under ~ was hidden: %q", Redact(in))
	}
}
