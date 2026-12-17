package analyzer

import (
	"math"
	"regexp"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
)

// capture_key_material (#5210): a regex rule whose evidence is "a secret is
// written into the command" names the capture group that holds the value,
// and fires only where that value is a literal with the shape of key
// material. The rule's pattern says WHERE a secret goes (a variable whose
// only meaning is a secret, a client's password option); this gate says the
// thing that went there is one.
//
// It is the opposite direction of capture_under_cwd: that gate can only
// remove a match a rule had on main, so every doubt keeps the match. This
// gate is what justifies a BLOCK ("only BLOCK what you can justify"), so
// every doubt drops the match: a value the reading cannot judge is not key
// material, and the command decides what it decided without the rule.

// maxKeyMaterialScans bounds the values the gate judges per text. Past it the
// rule does not fire.
const maxKeyMaterialScans = 16

// minKeyMaterialLen is the shortest value judged key material. Shorter
// values are placeholders far more often than keys (`changeme`, `xxxx`,
// `secret`); the issue's measured cases are 40 characters.
const minKeyMaterialLen = 20

// minKeyMaterialEntropy in bits per character. The guardian's calibration
// (minCredentialEntropy, #3345): "not-a-real-credential" measures ~3.33, a
// random 32-character hex digest ~3.8, base64 key material 4.3 or more.
const minKeyMaterialEntropy = 3.5

// keyMaterialPlaceholderWords mark a value as a stand-in. They are matched in
// the value lower-cased with '-', '_' and '.' removed (`change-me`,
// `YOUR_KEY`), and so is a run of four or more x. A value is a placeholder
// when such tokens cover all of it but fewer than minKeyMaterialLen
// characters: the rule internal/placeholder applies to provider-prefixed
// keys (#4958), here with no prefix and folded case. So `EXAMPLE`,
// `REPLACE_WITH_YOUR_KEY`, `your-secret-key-goes-here` and x padding are
// placeholders, while a 40-character key with EXAMPLE inside it (AWS's
// documented example keys, the value #5210 measured) still has 33 characters
// of key material and stays key-shaped. Because only a value that is mostly
// these words is excused, a word that happens to occur inside a real key
// costs it nothing, which is why the list may hold short words like "key".
var keyMaterialPlaceholderWords = [...]string{
	"example", "placeholder", "changeme", "replace", "your", "dummy", "fake", "sample", "redacted",
	"secret", "password", "token", "key", "here", "goes", "value", "insert",
}

// minPlaceholderXRun is the shortest run of x that counts as padding.
const minPlaceholderXRun = 4

// KeyMaterialCaptured reports whether re, matched against s, has a match
// whose group named group holds key material (IsKeyMaterial). Every value
// the regex can capture is judged, not only the leftmost match's: a value
// that fails is overwritten with ';' and the text is matched again, so a
// reference in the first named slot (`A=$X B=<key>`) does not hide a literal
// in the second. A value pattern must therefore exclude ';' (the shipped
// rules' do, as a shell word does), so the overwritten slot cannot capture
// again and no later word slides into it. The overwrite keeps every offset.
// At most maxKeyMaterialScans values.
func KeyMaterialCaptured(re *regexp.Regexp, s, group string) bool {
	if re == nil || group == "" {
		return false
	}
	idx := groupIndexes(re, group)
	if len(idx) == 0 {
		return false
	}
	for n := 0; n < maxKeyMaterialScans; n++ {
		abandon.Checkpoint() // a submatch scan per value (#4785)
		m := re.FindStringSubmatchIndex(s)
		if m == nil {
			return false
		}
		start, end := -1, -1
		for _, i := range idx {
			if 2*i+1 < len(m) && m[2*i] >= 0 {
				start, end = m[2*i], m[2*i+1]
				break
			}
		}
		if start < 0 || end <= start {
			// A branch with no value slot matched: nothing to judge.
			return false
		}
		if IsKeyMaterial(s[start:end]) {
			return true
		}
		s = s[:start] + strings.Repeat(";", end-start) + s[end:]
	}
	return false
}

// IsKeyMaterial reports whether v, one shell word as written, is a literal
// value with the shape of key material:
//
//   - literal: after one layer of matching outer quotes, no expansion,
//     substitution, glob, escape, inner quote or whitespace (`$X`, `$(…)`, a
//     backquote, `<your-key>`, `{{KEY}}`, `%KEY%`, `***`);
//   - not a path or an option word: it does not start with '/', '~', '.',
//     '@', '-' or "file:";
//   - long: at least minKeyMaterialLen bytes;
//   - not a placeholder: placeholder tokens (keyMaterialPlaceholderWords, a
//     run of x) do not cover all but fewer than minKeyMaterialLen characters;
//   - high entropy: at least minKeyMaterialEntropy bits per character.
func IsKeyMaterial(v string) bool {
	if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	if len(v) < minKeyMaterialLen {
		return false
	}
	if strings.ContainsAny(v, " \t\r\n$`<>{}[]*?%()\\'\"") {
		return false
	}
	switch v[0] {
	case '/', '~', '.', '@', '-':
		return false
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "file:") {
		return false
	}
	if placeholderShaped(lower) {
		return false
	}
	return shannonBits(v) >= minKeyMaterialEntropy
}

// placeholderShaped reports whether lower (a value, lower-cased) is made of
// placeholder tokens with fewer than minKeyMaterialLen other characters, not
// counting the separators '-', '_' and '.'. See keyMaterialPlaceholderWords.
func placeholderShaped(lower string) bool {
	folded := strings.NewReplacer("-", "", "_", "", ".", "").Replace(lower)
	covered := make([]bool, len(folded))
	found := false
	for _, w := range keyMaterialPlaceholderWords {
		for i := 0; i+len(w) <= len(folded); {
			j := strings.Index(folded[i:], w)
			if j < 0 {
				break
			}
			found = true
			for k := i + j; k < i+j+len(w); k++ {
				covered[k] = true
			}
			i += j + len(w)
		}
	}
	for i := 0; i < len(folded); {
		if folded[i] != 'x' {
			i++
			continue
		}
		j := i
		for j < len(folded) && folded[j] == 'x' {
			j++
		}
		if j-i >= minPlaceholderXRun {
			found = true
			for k := i; k < j; k++ {
				covered[k] = true
			}
		}
		i = j
	}
	if !found {
		return false
	}
	rest := 0
	for _, c := range covered {
		if !c {
			rest++
		}
	}
	return rest < minKeyMaterialLen
}

// shannonBits is the Shannon entropy of s's bytes, in bits per byte.
func shannonBits(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
