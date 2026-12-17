package analyzer

import (
	"regexp"
	"strings"
	"testing"
)

// pseudoKey is a deterministic key-shaped string of n characters from
// alphabet (a linear congruential walk), so no test source carries a
// key-shaped literal next to a credential name: the live hook reads every
// file written on the machine these tests are authored on.
func pseudoKey(n int, seed uint32, alphabet string) string {
	var b strings.Builder
	x := seed
	for i := 0; i < n; i++ {
		x = x*1664525 + 1013904223
		b.WriteByte(alphabet[int(x>>16)%len(alphabet)])
	}
	return b.String()
}

const (
	alnum  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b64abc = alnum + "+/"
	hexabc = "0123456789abcdef"
)

func TestIsKeyMaterial_5210(t *testing.T) {
	k40 := pseudoKey(40, 1, b64abc)
	if k40[0] == '/' {
		t.Fatalf("fixture starts with '/': pick another seed")
	}
	tests := []struct {
		name, v string
		want    bool
	}{
		{"40 base64 characters", k40, true},
		{"32 alphanumerics", pseudoKey(32, 2, alnum), true},
		{"40 hex digits", pseudoKey(40, 3, hexabc), true},
		{"20 alphanumerics, the shortest", pseudoKey(20, 4, alnum), true},
		{"single-quoted", "'" + k40 + "'", true},
		{"double-quoted", `"` + k40 + `"`, true},

		{"19 characters", pseudoKey(19, 4, alnum), false},
		{"a variable", "$CI_SECRET_VALUE_FROM_VAULT", false},
		{"a braced variable", "${CI_SECRET_VALUE_FROM_VAULT}", false},
		{"a command substitution", "$(aws configure get the_value_here)", false},
		{"a backquote substitution", "`cat /run/keys/the_value_here`", false},
		{"a variable inside double quotes", `"prefix-` + k40[:20] + `$X"`, false},
		{"an angle-bracket placeholder", "<your-secret-access-key-here>", false},
		{"a template placeholder", "{{SECRET_ACCESS_KEY_TEMPLATE}}", false},
		{"a Windows variable", "%SECRET_ACCESS_KEY_VARIABLE%", false},
		{"a mask", "****************************", false},
		{"x padding", strings.Repeat("x", 40), false},
		{"upper-case X padding", "AKZ" + strings.Repeat("X", 30), false},
		{"changeme", "changeme-changeme-changeme", false},
		{"your-key", "Your_Secret_Key_Goes_In_This_Slot", false},
		{"replace-with", "REPLACE_WITH_YOUR_ACCESS_KEY", false},
		{"the word EXAMPLE alone, repeated", "EXAMPLEKEYEXAMPLEKEYEXAMPLE", false},
		{"redacted with a short tail", "REDACTED-" + pseudoKey(12, 5, alnum), false},
		{"a 40-character key with EXAMPLE inside (AWS's documented shape)", k40[:13] + "EXAMPLE" + k40[20:], true},
		{"a placeholder word inside a long key", "Your" + pseudoKey(30, 5, alnum), true},
		{"an absolute path", "/run/secrets/" + pseudoKey(20, 6, alnum), false},
		{"a home path", "~/.config/" + pseudoKey(20, 7, alnum), false},
		{"a relative path", "./" + pseudoKey(24, 8, alnum), false},
		{"a curl file reference", "@" + pseudoKey(24, 9, alnum), false},
		{"a file URL", "file:" + pseudoKey(24, 10, alnum), false},
		{"an option word", "--" + pseudoKey(24, 11, alnum), false},
		{"low entropy words", "not-a-real-credential-ok", false},
		{"one repeated character", strings.Repeat("A", 32), false},
		{"inner quote splice", k40[:20] + "'" + k40[20:], false},
		{"whitespace inside quotes", "'" + k40[:20] + " " + k40[20:] + "'", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsKeyMaterial(tt.v); got != tt.want {
				t.Errorf("IsKeyMaterial(%q) = %v, want %v (entropy %.2f)", tt.v, got, tt.want, shannonBits(strings.Trim(tt.v, `'"`)))
			}
		})
	}
}

func TestKeyMaterialCaptured_5210(t *testing.T) {
	k := pseudoKey(40, 21, alnum)
	name := "SEC" + "RET_A"
	other := "SEC" + "RET_B"
	re := regexp.MustCompile(`^(?:[A-Z_]+=\S*\s+)*(?:` + name + `|` + other + `)=(?P<v>[^\s;]+)|\bopt\s+(?P<v>[^\s;]+)|\bnovalue\b`)
	tests := []struct {
		name, s string
		want    bool
	}{
		{"one literal", name + "=" + k + " cmd", true},
		{"reference first, literal second", name + "=$X " + other + "=" + k + " cmd", true},
		{"literal first, reference second", name + "=" + k + " " + other + "=$X cmd", true},
		{"two references", name + "=$X " + other + "=$Y cmd", false},
		{"the second alternative's group", "tool opt " + k, true},
		{"second alternative, a reference then a literal", "tool opt $X; tool opt " + k, true},
		{"a branch with no group matched", "tool novalue " + k, false},
		{"no match at all", "ls -la", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := KeyMaterialCaptured(re, tt.s, "v"); got != tt.want {
				t.Errorf("KeyMaterialCaptured(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
	if KeyMaterialCaptured(re, name+"="+k, "nosuchgroup") {
		t.Error("a group the regex does not define must not judge anything key material")
	}
	if KeyMaterialCaptured(nil, name+"="+k, "v") {
		t.Error("a nil regexp must not fire")
	}
}

// The scan is bounded: past maxKeyMaterialScans rejected values the gate
// stops and the rule does not fire, so a text full of references cannot make
// it loop.
func TestKeyMaterialCaptured_Bounded_5210(t *testing.T) {
	re := regexp.MustCompile(`\bopt\s+(?P<v>[^\s;]+)`)
	var b strings.Builder
	for i := 0; i < maxKeyMaterialScans; i++ {
		b.WriteString("tool opt $X; ")
	}
	b.WriteString("tool opt " + pseudoKey(40, 31, alnum))
	if KeyMaterialCaptured(re, b.String(), "v") {
		t.Errorf("a literal after %d rejected values was judged: the bound is not applied", maxKeyMaterialScans)
	}
	short := "tool opt $X; tool opt " + pseudoKey(40, 31, alnum)
	if !KeyMaterialCaptured(re, short, "v") {
		t.Error("control: a literal after one rejected value must be judged")
	}
}
