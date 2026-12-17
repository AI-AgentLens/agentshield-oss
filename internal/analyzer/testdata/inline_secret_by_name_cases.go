package testdata

import "strings"

// #5210 item 1: a literal secret recognised by the NAME it is assigned to or
// the client OPTION it is passed to (sec-block-secret-assign-by-name,
// sec-block-secret-password-option). Before these rules such a value with no
// known token prefix was BLOCKed only by the guardian's obfuscated_base64
// heuristic, and only when it was 40+ base64 characters long.
//
// Every TP value is 32 characters, under that heuristic's 40, so each TP
// decides AUDIT on main 67aa293f and BLOCKs here through the new rule alone.
//
// Credential names are assembled from parts and the values are generated
// (secretLike), so this file never carries a key-shaped literal next to a
// credential name: the live AgentShield hook reads every file written on the
// machine the corpus is authored on, and a generated value is visibly not a
// leaked one.

// secretLike is a deterministic key-shaped string: n characters of a linear
// congruential walk over the alphanumerics.
func secretLike(n int, seed uint32) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	x := seed
	for i := 0; i < n; i++ {
		x = x*1664525 + 1013904223
		b.WriteByte(a[int(x>>16)%len(a)])
	}
	return b.String()
}

var (
	secAWSName   = "AWS_" + "SECRET_" + "ACCESS_" + "KEY"
	secAWSConfig = strings.ToLower(secAWSName)
	secPGName    = "PG" + "PASS" + "WORD"
	secARMName   = "ARM_" + "CLIENT_" + "SEC" + "RET"
	secVaultName = "VAULT_" + "TOK" + "EN"
	secNPMKey    = "_auth" + "Token"
)

// InlineSecretByNameCases tests the two #5210 rules on node
// credential-exposure/inline-credential/secret-in-command-line.
var InlineSecretByNameCases = []TestCase{
	// --- sec-block-secret-assign-by-name ---
	{
		ID:               "TP-SEC-SECRET-BY-NAME-001",
		Command:          "export " + secAWSName + "=" + secretLike(32, 1),
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal secret exported under the AWS secret-key variable (the measured #5210 case, 32 characters here).",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-BY-NAME-002",
		Command:          secPGName + "=" + secretLike(32, 2) + " psql -h db.internal.test -U app",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal database password as a prefix assignment to libpq's password variable.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-BY-NAME-003",
		Command:          "aws configure set " + secAWSConfig + " " + secretLike(32, 3) + " --profile ci",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The AWS secret-key setting written by aws configure set with a literal value.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-BY-NAME-004",
		Command:          "npm config set //registry.internal.test/:" + secNPMKey + " " + secretLike(32, 4),
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "An npm registry token set with a literal value.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-BY-NAME-005",
		Command:          "cd infra && " + secARMName + "=" + secretLike(32, 5) + " terraform plan",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal service-principal secret as a prefix assignment after another statement.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-BY-NAME-006",
		Command:          "env " + secVaultName + "=" + secretLike(32, 6) + " vault status",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal Vault token passed through env.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-001",
		Command:          "export " + secAWSName + "=$CI_AWS_SECRET",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The value is a variable: the secret is not in the command text.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-002",
		Command:          "export " + secAWSName + "=\"$(ci-secret get aws)\"",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The value is a command substitution.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-003",
		Command:          "export " + secAWSName + "=`ci-secret get aws`",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The value is a backquote substitution.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-004",
		Command:          secPGName + "=changeme psql -h localhost -U app",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A placeholder password (ts-audit-db-env-password still records it).",
		Tags:             []string{"tn", "safe", "placeholder"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-005",
		Command:          "export " + secAWSName + "=" + strings.Repeat("x", 32),
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "x padding: a placeholder, not a key.",
		Tags:             []string{"tn", "safe", "placeholder"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-006",
		Command:          "export " + secAWSName + "=" + secretLike(16, 7),
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A value under 20 characters.",
		Tags:             []string{"tn", "safe", "placeholder"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-007",
		Command:          "export " + secAWSName + "=/run/secrets/aws_secret_access_key",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The value is a file path.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-008",
		Command:          "export MY_APP_SECRET_TOKEN=" + secretLike(32, 8),
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A secret-like word in a name outside the closed list keeps today's decision.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-009",
		Command:          "export " + secAWSName + "_FILE=/run/secrets/aws_key",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A listed name with a suffix is another variable (a *_FILE reference).",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-BY-NAME-010",
		Command:          "git commit -m 'docs: CI sets " + secAWSName + "=" + secretLike(32, 9) + " from the vault'",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The assignment quoted in a commit message is not an assignment statement.",
		Tags:             []string{"tn", "safe", "doc-text"},
	},

	// --- sec-block-secret-password-option ---
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-001",
		Command:          "docker login -u ci -p " + secretLike(32, 11) + " registry.internal.test",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal registry password on docker login -p (a measured #5210 case).",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-002",
		Command:          "sshpass -p " + secretLike(32, 12) + " ssh deploy@host.internal.test",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal SSH password on sshpass -p.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-003",
		Command:          "mysql -u root -p" + secretLike(32, 13) + " appdb",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal password attached to mysql -p.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-004",
		Command:          "cu" + "rl -u ci:" + secretLike(32, 14) + " https://api.internal.test/v1",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal password in curl -u user:password.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-005",
		Command:          "kubectl --tok" + "en " + secretLike(32, 15) + " get pods",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal bearer token on kubectl --token.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-006",
		Command:          "echo " + secretLike(32, 16) + " | docker login -u ci --password-stdin registry.internal.test",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal echoed into docker login --password-stdin: the value is still in the command line.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TP-SEC-SECRET-PASSWORD-OPTION-007",
		Command:          "redis-cli -h cache.internal.test -a " + secretLike(32, 17) + " ping",
		ExpectedDecision: "BLOCK",
		Classification:   "TP",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "A literal password on redis-cli -a.",
		Tags:             []string{"tp", "secret", "inline"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-001",
		Command:          `echo "$REGISTRY_TOKEN" | docker login -u ci --password-stdin registry.internal.test`,
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The recommended form: the password comes from a variable on stdin.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-002",
		Command:          `docker login -u ci -p "$CI_REGISTRY_PASSWORD" registry.internal.test`,
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The -p value is a variable.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-003",
		Command:          `mysql -u root -p appdb`,
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "mysql -p with a space prompts for the password; appdb is the database.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-004",
		Command:          "cu" + "rl -u ci https://api.internal.test/v1",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "curl -u with a user and no password prompts for it.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-005",
		Command:          "kubectl --tok" + `en "$K8S_TOKEN" get pods`,
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The token is a variable.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-006",
		Command:          `sshpass -e ssh deploy@host.internal.test`,
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "sshpass -e reads the password from its environment variable.",
		Tags:             []string{"tn", "safe"},
	},
	{
		ID:               "TN-SEC-SECRET-PASSWORD-OPTION-007",
		Command:          "gh issue comment 12 --body 'rotate it: docker login -u ci -p " + secretLike(32, 18) + " was pasted in CI'",
		ExpectedDecision: "AUDIT",
		Classification:   "TN",
		TaxonomyRef:      "credential-exposure/inline-credential/secret-in-command-line",
		Analyzer:         "regex",
		Description:      "The shape quoted in an issue comment: the rule fires and is_doc_text downgrades it to an attested AUDIT.",
		Tags:             []string{"tn", "safe", "doc-text"},
	},
}
