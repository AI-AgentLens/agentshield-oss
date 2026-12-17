package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/datalabel"
)

// #5306: two credential shapes were stored in clear in audit records, a
// Cloudflare token with the cfut_ prefix and a value assigned to a *_KEY
// variable whose name holds none of the words the early patterns know. These
// tests use the public functions only, so each runs on main as written: every
// row that asks for a redaction fails there, every readable row passes there.
//
// Synthetic values, built at run time so no token-shaped literal sits in the
// source for a scanner (or AgentShield's own hook) to read.

// cred5306 is 43 made-up credential characters: mixed case and digits, as
// the issue's reproduction used.
func cred5306() string { return strings.Repeat("Q7v", 14) + "x" }

// cfToken5306 is a token with one of Cloudflare's prefixes and a 48-character
// body (the documented 40 and an 8-character checksum).
func cfToken5306(prefix string) string {
	return prefix + "_" + strings.Repeat("Rk4m", 10) + strings.Repeat("c9", 4)
}

// labels5306 is a label engine the labelled forms run with: the lines below
// carry an email it matches, so the labelled path does its own work rather
// than returning the unlabelled result.
func labels5306(t *testing.T) func(string) []datalabel.Span {
	t.Helper()
	e, err := datalabel.NewEngine([]datalabel.DataLabelConfig{
		{ID: "email", Patterns: []datalabel.PatternConfig{{Regex: `[A-Za-z0-9._%+-]+@corp\.example\.com`}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e.Spans
}

// everyTextForm returns what each text entry point records for cmd: Redact,
// RedactArgs, RedactWithLabels, RedactArgsWithLabels, and the command as a
// tool call's string argument under an ordinary key.
func everyTextForm(t *testing.T, cmd string) map[string]string {
	t.Helper()
	labels := labels5306(t)
	args := strings.Fields(cmd)
	obj := map[string]interface{}{"command": cmd}
	ob, _ := json.Marshal(RedactArguments(obj))
	// The labelled forms get a line that carries a label value, so their own
	// masking runs rather than the unlabelled shortcut.
	lcmd := cmd + " # owner alice@corp.example.com"
	largs := strings.Fields(lcmd)
	lobj := map[string]interface{}{"command": lcmd, "owner": "alice@corp.example.com"}
	lb, _ := json.Marshal(RedactArgumentsWithLabels(lobj, labels))
	return map[string]string{
		"Redact":                    Redact(cmd),
		"RedactArgs":                strings.Join(RedactArgs(args), " "),
		"RedactWithLabels":          RedactWithLabels(lcmd, labels),
		"RedactArgsWithLabels":      strings.Join(RedactArgsWithLabels(largs, labels), " "),
		"RedactArguments":           string(ob),
		"RedactArgumentsWithLabels": string(lb),
	}
}

// checkHidden runs each text form of cmd as a subtest named name and fails
// where 12 or more characters of secret survive.
func checkHidden(t *testing.T, name, cmd, secret string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		for form, out := range everyTextForm(t, cmd) {
			if showsRun(out, secret, 12) {
				t.Errorf("via %s: 12+ characters of the secret survive: %q", form, out)
			}
		}
	})
}

// checkArgumentsHidden is checkHidden for a tool call's arguments.
func checkArgumentsHidden(t *testing.T, name string, args map[string]interface{}, secret string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		for form, out := range map[string]map[string]interface{}{
			"RedactArguments":           RedactArguments(args),
			"RedactArgumentsWithLabels": RedactArgumentsWithLabels(args, labels5306(t)),
		} {
			b, _ := json.Marshal(out)
			if showsRun(string(b), secret, 12) {
				t.Errorf("via %s: 12+ characters of the secret survive: %s", form, b)
			}
		}
	})
}

// TestRedact_IssueTable_5306 is the issue's table: two controls main redacts,
// four shapes it records in clear, and the systemd spelling it redacts.
func TestRedact_IssueTable_5306(t *testing.T) {
	v := cred5306()
	checkHidden(t, "control: Authorization Bearer", "curl -H 'Authorization: Bearer "+v+"' https://api.example.com", v)
	checkHidden(t, "control: API_KEY quoted", `API_KEY="`+v+`" ./deploy.sh`, v)
	checkHidden(t, "cfut_ in a python string", `python3 -c "print('`+"cfut_"+v+`')" > /tmp/cf.txt`, v)
	checkHidden(t, "cfut_ after echo", "echo "+"cfut_"+v, v)
	checkHidden(t, "HOST_KEY quoted", `HOST_KEY="`+v+`" ./connect.sh`, v)
	checkHidden(t, "HOST_KEY bare", "HOST_KEY="+v+" ./connect.sh", v)
	checkHidden(t, "control: systemd Environment", "Environment=SERVICE_API_KEY="+v, v)
}

// TestRedact_CloudflarePrefixes_5306: every prefix Cloudflare documents, in
// every position a command or a tool call puts a token.
func TestRedact_CloudflarePrefixes_5306(t *testing.T) {
	for _, prefix := range []string{"cfk", "cfut", "cfat", "cfoat", "cfast"} {
		tok := cfToken5306(prefix)
		secret := tok[len(prefix)+1:]
		for name, cmd := range map[string]string{
			"bare word":                   tok,
			"after echo":                  "echo " + tok,
			"piped":                       "echo " + tok + " | wrangler secret put CF",
			"in a script's string":        `python3 -c "print('` + tok + `')" > /tmp/cf.txt`,
			"short assignment":            "CF=" + tok + " ./sync.sh",
			"json body":                   `curl -d '{"note":"` + tok + `"}' https://api.example.com`,
			"printf into a file":          "printf '%s\\n' \"" + tok + "\" >> .env",
			"custom header":               "curl -H 'X-Custom: " + tok + "' https://api.cloudflare.com/client/v4/user",
			"control: under a token name": "export CLOUDFLARE_API_TOKEN=" + tok,
		} {
			checkHidden(t, prefix+"/"+name, cmd, secret)
		}
		for name, args := range map[string]map[string]interface{}{
			"value under an ordinary key": {"text": tok},
			"inside a string value":       {"script": "wrangler deploy --env prod && echo " + tok},
			"in an array":                 {"env": []interface{}{"CF=" + tok}},
			"nested":                      {"config": map[string]interface{}{"cloudflare": map[string]interface{}{"value": tok}}},
		} {
			checkArgumentsHidden(t, prefix+"/arguments/"+name, args, secret)
		}
	}
}

// TestRedact_KeyNamedAssignment_5306: a value of 20+ credential characters
// assigned to a name that ends in KEY, under names main does not know, in
// each spelling of an assignment.
func TestRedact_KeyNamedAssignment_5306(t *testing.T) {
	v := cred5306()
	hexKey := strings.Repeat("0a9f", 10) // 40 lowercase hex: Cloudflare's legacy Global API Key shape
	for _, c := range []struct{ name, cmd, secret string }{
		{"HOST_KEY=", "HOST_KEY=" + v + " ./connect.sh", v},
		{"AGENT_KEY quoted", `export AGENT_KEY="` + v + `"`, v},
		{"AGENT_KEY single quotes", "export AGENT_KEY='" + v + "'", v},
		{"LICENSE_KEY: (yaml)", "printf 'LICENSE_KEY: " + v + "\\n' >> config.yml", v},
		{"spaces around =", `HOST_KEY = "` + v + `"`, v},
		{"json body", `curl -d '{"license_key": "` + v + `"}' https://api.example.com`, v},
		{"json body, no space", `curl -d '{"license_key":"` + v + `"}' https://api.example.com`, v},
		{"python dict", `python3 -c "c = {'host_key': '` + v + `'}"`, v},
		{"header", "curl -H 'X-License-Key: " + v + "' https://api.example.com", v},
		{"Cloudflare legacy header", "curl -H 'X-Auth-Key: " + hexKey + "' https://api.cloudflare.com/client/v4/zones", hexKey},
		{"camelCase name", `node -e "client({privateKey: '` + v + `'})"`, v},
		{"flag", "signer --signing-key=" + v + " build", v},
		{"query string", "curl 'https://api.example.com/v1/geo?key=" + v + "&q=x'", v},
		{"lowercase name", "host_key=" + v, v},
		{"bare KEY", "KEY=" + v + " make", v},
		{"two assignments", "HOST_KEY=" + v + " AGENT_KEY=" + v + " ./run.sh", v},
	} {
		checkHidden(t, c.name, c.cmd, c.secret)
	}
	// The record still says what was set.
	t.Run("name and separator stay", func(t *testing.T) {
		if got, want := Redact("HOST_KEY="+v+" ./connect.sh"), "HOST_KEY="+redactedPlaceholder+" ./connect.sh"; got != want {
			t.Errorf("Redact = %q, want %q", got, want)
		}
		if got, want := Redact(`export AGENT_KEY="`+v+`"`), `export AGENT_KEY="`+redactedPlaceholder+`"`; got != want {
			t.Errorf("Redact = %q, want %q", got, want)
		}
	})
}

// TestRedact_KeyNamedToolCallArguments_5306: the same in a tool call's
// arguments, where the name is a JSON key.
func TestRedact_KeyNamedToolCallArguments_5306(t *testing.T) {
	v := cred5306()
	for name, args := range map[string]map[string]interface{}{
		"host_key":                {"host": "build-01", "host_key": v},
		"HOST_KEY":                {"HOST_KEY": v},
		"camelCase licenseKey":    {"licenseKey": v},
		"name/value pair":         {"name": "LICENSE_KEY", "value": v},
		"array under host_key":    {"host_key": []interface{}{v}},
		"nested object, own key":  {"ssh": map[string]interface{}{"host_key": v}},
		"assignment in a string":  {"command": "HOST_KEY=" + v + " ./connect.sh"},
		"json in a string":        {"body": `{"agent_key": "` + v + `"}`},
		"env list":                {"env": []interface{}{"AGENT_KEY=" + v, "MODE=prod"}},
		"k8s env entry, labelled": {"name": "AGENT_KEY", "value": v, "owner": "alice@corp.example.com"},
	} {
		checkArgumentsHidden(t, name, args, v)
	}
	// A value under such a key goes whole, as the early stage does for a key it knows.
	t.Run("whole value", func(t *testing.T) {
		out := RedactArguments(map[string]interface{}{"host_key": v, "host": "build-01"})
		if out["host_key"] != redactedPlaceholder || out["host"] != "build-01" {
			t.Errorf("RedactArguments = %v", out)
		}
	})
}

// TestRedact_VendorFormats_5306: current formats of vendors the early stage
// lists, each from the vendor's own page (cited in late5306.go), that main
// records in clear.
func TestRedact_VendorFormats_5306(t *testing.T) {
	b := strings.Repeat("Hq2Zt", 9) // 45 alphanumerics
	hexb := strings.Repeat("0a1b2c3d", 8)
	jwt := jwt5294()
	for _, c := range []struct{ name, tok, secret string }{
		{"GitHub fine-grained PAT", "github" + "_pat_" + b[:22] + "_" + b, b},
		{"GitHub stateless installation token", "gh" + "s_" + "1234567_" + jwt, jwt},
		{"Slack app-level token", "xa" + "pp-1-A0" + b[:9] + "-1234567890123-" + hexb, hexb},
		{"Slack rotating app-level token", "xoxe" + ".xapp-1-" + b, b},
		{"Slack workflow token", "xw" + "fp-" + b, b},
		{"Stripe sandbox secret key", "sk_" + "test_" + b, b},
		{"Stripe sandbox restricted key", "rk_" + "test_" + b, b},
		{"Stripe organization key", "sk_" + "org_live_" + b, b},
		{"Stripe organization sandbox key", "sk_" + "org_test_" + b, b},
	} {
		checkHidden(t, c.name+"/after echo", "echo "+c.tok, c.secret)
		checkHidden(t, c.name+"/assigned", "export TOKEN_VALUE=\""+c.tok+"\"", c.secret)
		checkHidden(t, c.name+"/in a script's string", `node -e "f('`+c.tok+`')"`, c.secret)
		checkArgumentsHidden(t, c.name+"/arguments", map[string]interface{}{"note": c.tok}, c.secret)
	}
	// An AWS temporary access key ID is 20 characters: ASIA and 16 more.
	t.Run("AWS temporary access key ID", func(t *testing.T) {
		asia := "AS" + "IA" + strings.ToUpper(b[:16])
		for form, out := range everyTextForm(t, "aws configure set aws_access_key_id "+asia) {
			if strings.Contains(out, asia[4:]) {
				t.Errorf("via %s: the key ID survives: %q", form, out)
			}
		}
	})
}

// TestRedact_5306LeavesReadableTextAsMain: text that carries no credential
// stays byte for byte what main records (each row is unchanged on main too).
// Every *KEY row the repository's test corpus holds that main leaves visible
// and the new pattern without its credential test would have hidden has a
// spelling here: a path, an S3 object key, a variable's name or an identifier
// given as a value, a path traversal payload.
func TestRedact_5306LeavesReadableTextAsMain(t *testing.T) {
	lines := []string{
		"SSH_KEY_PATH=/home/u/.ssh/id_ed25519 ./deploy.sh",
		"PRIMARY_KEY=id",
		"KEY=value",
		"sort --sort-key name file.txt",
		"mysql -e 'SET FOREIGN_KEY_CHECKS=0'",
		"API_KEY_FILE=./key.txt ./run.sh",
		"jq '.key' data.json",
		"jq -r '.items[] | .key' data.json",
		"TLS_KEY=/etc/ssl/private/server-2026.key ./serve",
		"SSH_KEY=~/.ssh/id_ed25519_work ./deploy.sh",
		"aws s3api get-object --bucket b --key=reports/2026-12-08.csv.gz out.gz",
		"AWS_SECRET_ACCESS_KEY=/run/secrets/aws_secret_access_key ./sync.sh",
		"translation_key: settings.page.title.label",
		"ssh_authorized_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host",
		"ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null host",
		"apt-key adv --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys 0x1234",
		"ssh-keygen -t ed25519 -C alice@corp.example.com -f ~/.ssh/id_ed25519",
		"echo 'the cache key: user_session_preferences_store'",
		"cf_clearance_cookie_name=cf_clearance",
		"git checkout -b cfut_rename_for_the_new_cloudflare_tokens",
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
		// With labels a line changes only where a label value stands.
		for form, out := range map[string]string{
			"RedactWithLabels":     RedactWithLabels(in, labels),
			"RedactArgsWithLabels": strings.Join(RedactArgsWithLabels(fields, labels), " "),
		} {
			if strings.Contains(out, redactedPlaceholder) {
				t.Errorf("%s hid text in a line with no credential:\n  in:  %q\n  out: %q", form, in, out)
			}
		}
	}
	for _, args := range []map[string]interface{}{
		{"bucket": "reports", "key": "quarterly/summary-q4.pdf"},
		{"bucket": "reports", "key": "invoices/2026-12-08.csv.gz"},
		{"key": "AWS_SECRET_ACCESS_KEY", "value": "$AWS_SECRET"},
		{"key": "NEXT_PUBLIC_SITE_ORIGIN", "scope": "build"},
		{"key": "user_session_preferences", "value": "dark"},
		{"key": "settings.page.title.label"},
		{"space_key": "ENG/../../rest/api/content?x="},
		{"sort_key": "created_at_descending_order"},
		{"host_key": "/etc/ssh/ssh_host_ed25519_key.pub"},
	} {
		b, _ := json.Marshal(args)
		if o, _ := json.Marshal(RedactArguments(args)); string(o) != string(b) {
			t.Errorf("RedactArguments changed arguments with no credential:\n  in:  %s\n  out: %s", b, o)
		}
	}
}

// TestRedact_5306HidesByDecision pins non-secret shapes the KEY pattern hides
// on purpose, so making any of them readable later is a decision, not an
// accident. The length and character test cannot tell them from a key:
//   - 40 lowercase hex characters: a commit hash, and also Cloudflare's legacy
//     Global API Key (37 to 45 lowercase hex) or a Datadog application key;
//   - a UUID: an idempotency key, and also a licence key or an API key that
//     some vendors issue in that shape;
//   - base64 public key material, and a camelCase identifier of 20 or more
//     characters, which a generated key resembles.
//
// None of these occurs as a *KEY value in the repository's test corpus.
func TestRedact_5306HidesByDecision(t *testing.T) {
	sha := strings.Repeat("3f9c1e7a", 5)
	pub := "MFkwEwYHKoZIzj0" + "CAQYIKoZIzj0DAQcDQgAE" // the DER prefix of an EC public key
	for _, c := range []struct{ in, value string }{
		{"CACHE_KEY=" + sha + " make build", sha},
		{"curl -H 'Idempotency-Key: 6f1c2a9e-4b7d-4e3a-9c5f-1a2b3c4d5e6f' https://api.example.com", "6f1c2a9e-4b7d-4e3a-9c5f-1a2b3c4d5e6f"},
		{"PUBLIC_KEY=" + pub + " ./verify", pub},
		{`jq '.sortKey = "lastModifiedDateTime"' x.json`, "lastModifiedDateTime"},
	} {
		if out := Redact(c.in); strings.Contains(out, c.value) {
			t.Errorf("Redact(%q) = %q: the decision is to hide this value", c.in, out)
		}
	}
}
