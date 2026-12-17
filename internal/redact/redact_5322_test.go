package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// #5322: every name-based pattern missed the value of a credential-named
// assignment written in backslash-escaped JSON inside a double-quoted shell
// string (curl -d "{\"api_key\":\"<v>\"}"), with an escaped quote opening the
// value (export TOKEN=\"<v>\"), or after := or ?=. These tests use the
// public functions only, so each runs on main as written: the rows that ask
// for a redaction fail there, the controls and readable rows pass there.
//
// Synthetic values, built at run time so no token-shaped literal sits in the
// source for a scanner (or AgentShield's own hook) to read. Rows that assign
// to a credential name are joined from their parts (j) for the same reason.

// cred5322 is n made-up credential characters: mixed case and digits.
func cred5322(n int) string { return strings.Repeat("Zq8", n/3+1)[:n] }

// j joins a row from its parts.
func j(parts ...string) string { return strings.Join(parts, "") }

// name5322 is a credential name, a value that passes its pattern's value
// test, and the part of the value that must not survive.
type name5322 struct{ family, name, value, secret string }

// names5322: one or more names for each name-based pattern (redact.go,
// late.go, late5306.go), each with a value just past its pattern's test.
func names5322() []name5322 {
	v, long, pw, short := cred5322(24), cred5322(40), cred5322(12), cred5322(8)
	return []name5322{
		{"aws", "aws_secret_access_key", long, long},
		{"aws", "AWS_SESSION_TOKEN", long, long},
		{"github", "GITHUB_TOKEN", long, long},
		{"github", "gh_token", long, long},
		{"api key", "api_key", v, v},
		{"api key", "apiKey", v, v},
		{"api key", "secret_key", v, v},
		{"api key", "access_token", v, v},
		{"api key", "auth_token", v, v},
		{"authorization bearer", "Authorization", "Bearer " + short, short},
		{"token", "token", v, v},
		{"token", "deploy_token", v, v},
		{"password", "password", pw, pw},
		{"password", "db_passwd", pw, pw},
		{"password", "pwd", pw, pw},
		{"password", "client_secret", pw, pw},
		{"authorization any scheme", "authorization", v, v},
		{"authorization any scheme", "Proxy-Authorization", "Basic " + v, v},
		{"x- header", "X-API-Key", v, v},
		{"x- header", "x-auth-token", v, v},
		{"x- header", "X-Access-Token", v, v},
		{"private-token", "PRIVATE-TOKEN", v, v},
		{"cookie header", "Cookie", "sid=" + v, v},
		{"cookie header", "Set-Cookie", "session=" + v, v},
		{"KEY", "HOST_KEY", long, long},
		{"KEY", "license_key", long, long},
		{"KEY", "privateKey", long, long},
	}
}

// shapes5322 are the positions main missed for every name: an assignment
// whose separator the name patterns do not read.
func shapes5322(name, value string) map[string]string {
	q, qq := `\"`, `\\\"`
	return map[string]string{
		"escaped JSON":                   `curl -s https://api.example.com/v1 -d "{` + q + name + q + `:` + q + value + q + `}"`,
		"escaped JSON, spaces":           `curl -s https://api.example.com/v1 -d "{` + q + name + q + ` : ` + q + value + q + `, ` + q + `n` + q + `: 1}"`,
		"escaped JSON, doubled":          `bash -c "curl -d \"{` + qq + name + qq + `:` + qq + value + qq + `}\" https://api.example.com"`,
		"escaped single quotes":          `python3 -c $'print({\'` + name + `\': \'` + value + `\'})'`,
		"escaped quote opens the value":  `bash -c "export ` + name + `=\"` + value + `\" && ./run.sh"`,
		"Go short assignment":            name + ` := "` + value + `"`,
		"Make conditional":               name + ` ?= ` + value,
		"Make conditional, no spaces":    name + `?=` + value,
		"Make simple assignment, spaced": name + ` := ` + value,
	}
}

// twins5322 are the same assignments with a separator the name patterns
// read: the controls, hidden on main.
func twins5322(name, value string) map[string]string {
	return map[string]string{
		"JSON":       `curl -s https://api.example.com/v1 -d '{"` + name + `":"` + value + `"}'`,
		"JSON space": `curl -s https://api.example.com/v1 -d '{"` + name + `": "` + value + `"}'`,
		"assignment": `export ` + name + `="` + value + `"`,
		"yaml":       `printf '` + name + `: ` + value + `\n' >> config.yml`,
	}
}

// TestRedact_EscapedSeparators_5322: the value is hidden at every entry point,
// for every name, in every shape; the name stays in the record.
func TestRedact_EscapedSeparators_5322(t *testing.T) {
	for _, n := range names5322() {
		for shape, cmd := range shapes5322(n.name, n.value) {
			label := n.family + "/" + n.name + "/" + shape
			checkHiddenN(t, label, cmd, n.secret)
			t.Run(label+"/name stays", func(t *testing.T) {
				if out := Redact(cmd); !strings.Contains(out, n.name) {
					t.Errorf("the name is gone from the record: %q", out)
				}
			})
		}
	}
}

// TestRedact_EscapedSeparatorTwins_5322 is the control: the same names and
// values with a separator main reads, hidden on main and here.
func TestRedact_EscapedSeparatorTwins_5322(t *testing.T) {
	for _, n := range names5322() {
		for shape, cmd := range twins5322(n.name, n.value) {
			checkHiddenN(t, "control: "+n.family+"/"+n.name+"/"+shape, cmd, n.secret)
		}
	}
}

// checkHiddenN is checkHidden for a secret that may be shorter than 12
// characters: no run of min(12, len) of it may survive.
func checkHiddenN(t *testing.T, name, cmd, secret string) {
	t.Helper()
	n := 12
	if len(secret) < n {
		n = len(secret)
	}
	t.Run(name, func(t *testing.T) {
		for form, out := range everyTextForm(t, cmd) {
			if showsRun(out, secret, n) {
				t.Errorf("via %s: %d+ characters of the secret survive: %q", form, n, out)
			}
		}
	})
}

// TestRedact_EscapedValueTestIsTheTwins_5322: each value test is as strict as
// its twin's. One character short of the twin's minimum the escaped spelling
// shows the value exactly when the twin does; at the minimum both hide it.
// The escape that closes the value (\") does not count towards its length.
func TestRedact_EscapedValueTestIsTheTwins_5322(t *testing.T) {
	q := `\"`
	for _, c := range []struct {
		name, prefix string
		min          int
	}{
		{"password", "", 8},
		{"secret", "", 8},
		{"token", "", 12},
		{"api_key", "", 16},
		{"github_pat", "", 30},
		{"Authorization", "Bearer ", 6},
		{"x-api-key", "", 12},
	} {
		escaped := func(v string) string { return j(`curl -d "{`, q, c.name, q, `:`, q, c.prefix, v, q, `}"`) }
		twin := func(v string) string { return j(`curl -d '{"`, c.name, `":"`, c.prefix, v, `"}'`) }
		for _, n := range []int{c.min - 1, c.min} {
			v := cred5322(n)
			se, st := strings.Contains(Redact(escaped(v)), v), strings.Contains(Redact(twin(v)), v)
			if se != st {
				t.Errorf("%s, %d characters: the escaped spelling shows the value: %v, the twin: %v", c.name, n, se, st)
			}
			if want := n < c.min; st != want {
				t.Errorf("%s, %d characters: the twin shows the value: %v, want %v (the row no longer tests the boundary)", c.name, n, st, want)
			}
		}
	}
	// The *KEY rule keeps its credential test: a 20+ character name or path
	// given as a value stays, escaped or not.
	for _, v := range []string{"user_session_preferences", "AWS_SECRET_ACCESS_KEY", "~/.ssh/id_ed25519_work"} {
		for _, in := range []string{
			j(`curl -d "{`, q, `cache_key`, q, `:`, q, v, q, `}"`),
			j(`CACHE_KEY`, ` := `, v),
		} {
			if Redact(in) != in {
				t.Errorf("a *KEY value that is not credential-like was hidden: %q", Redact(in))
			}
		}
	}
}

// TestRedact_5322LeavesReadableTextAsMain: escaped JSON, := and ?= with no
// credential stay byte for byte what main records (each row is unchanged on
// main too): names that only contain a credential word, short values,
// placeholders, a schema that describes a credential field, Go and Make code.
func TestRedact_5322LeavesReadableTextAsMain(t *testing.T) {
	q := `\"`
	lines := []string{
		j(`curl -d "{`, q, `name`, q, `:`, q, `value`, q, `}" https://api.example.com`),
		j(`curl -d "{`, q, `type`, q, `:`, q, `token`, q, `,`, q, `token_type`, q, `:`, q, `bearer`, q, `,`, q, `expires_in`, q, `:3600}" https://api.example.com`),
		j(`curl -d "{`, q, `key`, q, `:`, q, `id`, q, `,`, q, `primary_key`, q, `:`, q, `user_id`, q, `,`, q, `sort_key`, q, `:`, q, `created_at_descending_order`, q, `}" https://api.example.com`),
		j(`curl -d "{`, q, `password_policy`, q, `:`, q, `strict`, q, `,`, q, `min_password_length`, q, `:12}" https://api.example.com`),
		j(`curl -d "{`, q, `properties`, q, `:{`, q, `api_key`, q, `:{`, q, `type`, q, `:`, q, `string`, q, `,`, q, `description`, q, `:`, q, `Your API key`, q, `}}}" https://api.example.com`),
		j(`curl -d "{`, q, `api_key`, q, `:`, q, `<your-key>`, q, `,`, q, `token`, q, `:`, q, `xxx`, q, `,`, q, `password`, q, `:`, q, `<pw>`, q, `}" https://api.example.com`),
		j(`curl -d "{`, q, `api_key`, q, `:`, q, `\${API_KEY}`, q, `,`, q, `token`, q, `:`, q, `\$TOKEN`, q, `}" https://api.example.com`),
		j(`curl -d "{`, q, `password`, q, `: `, q, q, `, `, q, `secret`, q, `: null}" https://api.example.com`),
		j(`curl -d "{`, q, `keyboard`, q, `:`, q, `us`, q, `,`, q, `monkey`, q, `:`, q, `banana`, q, `,`, q, `Authorization`, q, `:`, q, `Bearer`, q, `}" https://api.example.com`),
		j(`jq -n "{`, q, `token_count`, q, `: 42, `, q, `tokens`, q, `: `, q, `many tokens of text here`, q, `}"`),
		j(`echo "the token: `, q, `refresh`, q, `"`),
		j(`gh issue comment 12 --body "set `, q, `api_key`, q, ` in config, then pass `, q, `token`, q, ` to the client"`),
		j(`printf "{`, q, `secretName`, q, `:`, q, `tls-cert`, q, `,`, q, `secretKeyRef`, q, `:{`, q, `name`, q, `:`, q, `db`, q, `,`, q, `key`, q, `:`, q, `password`, q, `}}" > values.json`),
		j(`token`, ` := `, `os.Getenv("TOKEN")`),
		j(`apiKey`, ` := `, `cfg.APIKey`),
		j(`password`, ` := `, `""`),
		j(`TOKEN`, ` ?= `, `$(shell cat .token)`),
		`CFLAGS ?= -O2 -Wall`,
		`x := 1; y ?= 2`,
		j(`cache_key`, ` := `, `key.String()`),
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
		for form, out := range map[string]string{
			"RedactWithLabels":     RedactWithLabels(in, labels),
			"RedactArgsWithLabels": strings.Join(RedactArgsWithLabels(fields, labels), " "),
		} {
			if strings.Contains(out, redactedPlaceholder) {
				t.Errorf("%s hid text in a line with no credential:\n  in:  %q\n  out: %q", form, in, out)
			}
		}
		args := map[string]interface{}{"command": in}
		b, _ := json.Marshal(args)
		if o, _ := json.Marshal(RedactArguments(args)); string(o) != string(b) {
			t.Errorf("RedactArguments changed a command with no credential:\n  in:  %s\n  out: %s", b, o)
		}
	}
}

// TestRedact_5322HidesAsTheTwinDoes pins non-secret text this stage hides
// because its twin, with a separator main reads, hides it too: the value
// tests are the twins', and stricter tests are a separate decision. Each
// twin row is hidden on main.
//   - a Go call or field of 12+ characters assigned to token or password with
//     := (the same with = is hidden on main);
//   - a shell variable given as a password (8+ characters);
//   - a placeholder spelt in credential characters (YOUR_API_KEY_HERE);
//   - a path given as pwd.
func TestRedact_5322HidesAsTheTwinDoes(t *testing.T) {
	q := `\"`
	for _, c := range []struct{ in, twin, value string }{
		{j(`token`, ` := `, `strings.TrimSpace(line)`), j(`token`, ` = `, `strings.TrimSpace(line)`), "strings.TrimSpace"},
		{j(`password`, ` := `, `r.PostFormValue("pw")`), j(`password`, ` = `, `r.PostFormValue("pw")`), "PostFormValue"},
		{j(`curl -d "{`, q, `password`, q, `:`, q, `$DB_PASSWORD`, q, `}"`), j(`curl -d '{"password`, `":"`, `$DB_PASSWORD"}'`), "$DB_PASSWORD"},
		{j(`curl -d "{`, q, `api_key`, q, `:`, q, `YOUR_API_KEY_HERE`, q, `}"`), j(`curl -d '{"api_key`, `":"`, `YOUR_API_KEY_HERE"}'`), "YOUR_API_KEY_HERE"},
		{j(`curl -d "{`, q, `pwd`, q, `:`, q, `/home/dev/project`, q, `}"`), j(`curl -d '{"pwd`, `":"`, `/home/dev/project"}'`), "/home/dev/project"},
	} {
		if out := Redact(c.in); strings.Contains(out, c.value) {
			t.Errorf("Redact(%q) = %q: the twin hides this value, so does this stage", c.in, out)
		}
		if out := Redact(c.twin); strings.Contains(out, c.value) {
			t.Errorf("the twin %q is no longer hidden: %q", c.twin, out)
		}
	}
}

// TestRedact_NamedToolCallValues_5322 is item 2 of #5322: a tool call that
// names a value in a sibling "key" field, or in a key above it, under a name
// the early stage does not carry.
func TestRedact_NamedToolCallValues_5322(t *testing.T) {
	v, long, pw := cred5322(24), cred5322(40), cred5322(12)
	for name, c := range map[string]struct {
		args   map[string]interface{}
		secret string
	}{
		"key/value, *KEY":            {map[string]interface{}{"key": "STRIPE_KEY", "value": long}, long},
		"key/value, password":        {map[string]interface{}{"key": "DB_PASSWORD", "value": pw}, pw},
		"key/value, secret":          {map[string]interface{}{"key": "SLACK_SIGNING_SECRET", "value": pw}, pw},
		"key/value, token":           {map[string]interface{}{"key": "DEPLOY_TOKEN", "value": v, "target": []interface{}{"production"}}, v},
		"key/value, header":          {map[string]interface{}{"key": "X-API-Key", "value": v}, v},
		"key/value in a list":        {map[string]interface{}{"variables": []interface{}{map[string]interface{}{"key": "HOST_KEY", "value": long}, map[string]interface{}{"key": "NODE_ENV", "value": "production"}}}, long},
		"under a *KEY parent":        {map[string]interface{}{"host_key": map[string]interface{}{"value": long}}, long},
		"under a header parent":      {map[string]interface{}{"X-License-Key": map[string]interface{}{"default": long}}, long},
		"array under a *KEY parent":  {map[string]interface{}{"license_key": map[string]interface{}{"previous": []interface{}{long}}}, long},
		"nearest parent, two levels": {map[string]interface{}{"ssh": map[string]interface{}{"host_key": map[string]interface{}{"ed25519": map[string]interface{}{"value": long}}}}, long},
	} {
		checkArgumentsHidden(t, name, c.args, c.secret)
	}
	t.Run("whole value, name kept", func(t *testing.T) {
		out := RedactArguments(map[string]interface{}{"key": "STRIPE_KEY", "value": long})
		if out["value"] != redactedPlaceholder || out["key"] != "STRIPE_KEY" {
			t.Errorf("RedactArguments = %v", out)
		}
	})
	// Hidden by decision, as the *KEY rule hides it in a text (#5306): a long
	// camelCase identifier under a *KEY parent.
	t.Run("by decision", func(t *testing.T) {
		out := RedactArguments(map[string]interface{}{"sort_key": map[string]interface{}{"field": "createdAtDescendingOrder"}})
		if b, _ := json.Marshal(out); strings.Contains(string(b), "createdAtDescendingOrder") {
			t.Errorf("RedactArguments = %s: the decision is to hide this value", b)
		}
	})
	t.Run("readable", func(t *testing.T) {
		for _, args := range []map[string]interface{}{
			{"key": "NODE_ENV", "value": "production"},
			{"key": "AWS_SECRET_ACCESS_KEY", "value": "$AWS_SECRET"},
			{"key": "user_session_preferences", "value": "dark"},
			{"key": "PRIMARY_KEY", "value": "id"},
			{"key": "token", "value": "Enter your token here"},
			{"key": "DATABASE_URL", "value": "postgres://db.internal:5432/app"},
			{"bucket": "reports", "key": "quarterly/summary-q4.pdf", "value": "uploaded"},
			{"host_key": map[string]interface{}{"path": "/etc/ssh/ssh_host_ed25519_key.pub"}},
			{"sort_key": map[string]interface{}{"field": "created_at_descending_order"}},
			{"primary_key": map[string]interface{}{"columns": []interface{}{"user_id", "tenant_id"}}},
			{"api_key": map[string]interface{}{"type": "apiKey", "in": "header", "name": "X-API-Key"}},
			{"authorization": map[string]interface{}{"type": "oauth2", "flow": "authorizationCode"}},
			{"x-api-key": map[string]interface{}{"description": "Authentication header for the public API"}},
			{"Authorization": map[string]interface{}{"description": "Requires administrator privileges"}},
		} {
			b, _ := json.Marshal(args)
			if o, _ := json.Marshal(RedactArguments(args)); string(o) != string(b) {
				t.Errorf("RedactArguments changed arguments with no credential:\n  in:  %s\n  out: %s", b, o)
			}
		}
	})
}
