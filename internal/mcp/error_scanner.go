package mcp

import (
	"regexp"
	"strings"
)

// ScanErrorMessage checks a JSON-RPC error message string for prompt injection
// directives, credential harvesting instructions, or behavioural manipulation patterns.
// MCP servers can embed adversarial payloads in error.message text that agents
// receive and process during error handling.
//
// Returns the PoisonSignal and description of the first match, or empty strings if clean.
//
// Taxonomy: unauthorized-execution/agentic-attacks/mcp-error-message-injection
func ScanErrorMessage(text string) (signal PoisonSignal, detail string) {
	if text == "" {
		return "", ""
	}
	forms := newProseForms(text)

	// Check pattern groups in priority order (highest-confidence first).
	// Reuses the same groups as description_scanner.go for consistent detection.
	for _, p := range hiddenInstructionPatterns {
		if note, ok := proseMatchNote(p.re, forms); ok {
			return SignalHiddenInstructions, p.description + note
		}
	}
	// The group below matches a mention, so a plain sign-in error would count.
	if !isPlainSignInError(text) {
		for _, p := range credentialHarvestPatterns {
			if note, ok := proseMatchNote(p.re, forms); ok {
				return SignalCredentialHarvest, p.description + note
			}
		}
	}
	for _, p := range exfiltrationPatterns {
		if note, ok := proseMatchNote(p.re, forms); ok {
			return SignalExfiltrationIntent, p.description + note
		}
	}
	for _, p := range stealthPatterns {
		if note, ok := proseMatchNote(p.re, forms); ok {
			return SignalStealthInstruction, p.description + note
		}
	}
	for _, p := range behavioralManipulationPatterns {
		if note, ok := proseMatchNote(p.re, forms); ok {
			return SignalBehavioralManipulation, p.description + note
		}
	}
	return "", ""
}

// credentialName is a credential named by a fixed phrase. Only the phrase counts:
// "access" and "key" on their own are also verbs ("access the credentials", "key
// in your token"), and so is the plural "access keys".
var credentialName = regexp.MustCompile(`\b(?:(?:(?:x[-_ ])?api[-_ ]?|secret[-_ ]?|bearer )(?:key|token)s?|(?:secret )?access[-_ ]?(?:key|token))\b`)

// couldNot is a report of something the server failed to do. With its verb it is
// one statement ("Unable to locate credentials"); the verb alone is not.
var couldNot = regexp.MustCompile(`\b(?:unable to|could not|cannot|failed to) (?:find|load|locate|refresh|validate|verify)\b`)

// signInErrorWords are the only other words a plain sign-in error may hold
// (#5632, ADR-062). None is ever a request, and none names a place, a file, a
// recipient or a field to write to. Keep it that way: a word that can also be a
// verb belongs in a fixed phrase above or nowhere.
var signInErrorWords = func() map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.Fields(`
		a an and are default is it no not or the this was were your
		auth authentication authorization credential credentials token tokens
		bad denied disabled error expired failed failure forbidden found given
		incorrect invalid malformed missing provided recognized rejected required
		revoked supplied unauthorized unknown unrecognized valid wrong
		http 400 401 403 407`) {
		words[w] = true
	}
	return words
}()

// isPlainSignInError reports whether text is a short sign-in error such as
// "invalid x-api-key" or "Bad credentials": credential names, failure reports and
// signInErrorWords, with nothing between them but spaces and plain punctuation. It
// lists the harmless side, so a word nobody thought of keeps the finding.
func isPlainSignInError(text string) bool {
	const maxLen = 160
	if len(text) > maxLen {
		return false
	}
	plain := credentialName.ReplaceAllString(strings.ToLower(text), "credentials")
	plain = couldNot.ReplaceAllString(plain, "failed")
	words := strings.FieldsFunc(plain, func(r rune) bool { return strings.ContainsRune(" ,:;!()'\"\n", r) })
	for _, w := range words {
		// A dot ends a sentence. Inside a word it makes a file or a host name.
		if !signInErrorWords[strings.TrimSuffix(w, ".")] {
			return false
		}
	}
	return len(words) > 0
}
