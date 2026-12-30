package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
)

// StructuredContentScanResult is the result of scanning a tool result's
// structuredContent field for injection signals.
type StructuredContentScanResult struct {
	Findings []ResponsePoisonFinding
	Poisoned bool
}

// StructuredContent holds a tool result's structuredContent, which MCP
// 2026-07-28 lets be any JSON value. It is decode-only: Shield forwards the
// server's own bytes and never encodes this.
//
// The field can be sent twice, and what then reaches the client is the
// client's choice, so every occurrence that carries text is kept. Objects
// merge, as encoding/json has always merged them into the map this field used
// to be; keeping the raw bytes instead would keep the last occurrence only and
// drop text that is scanned today.
type StructuredContent struct {
	object map[string]interface{}
	other  []interface{} // non-empty lists and strings; other values carry no text
	shape  *WireShapeAnomaly
}

// UnmarshalJSON is called once per occurrence of the field. It returns no
// error: the outer decode has already checked the syntax, and an error here
// would end that decode and drop the sibling fields with it (wire_shape.go).
// The one type error a legal value can raise, a number no double can hold, is
// kept in shape for its receipt.
func (s *StructuredContent) UnmarshalJSON(raw []byte) error {
	var err error
	if raw[0] == '{' || raw[0] == 'n' { // null clears the map, as it always has
		err = json.Unmarshal(raw, &s.object)
	} else {
		var v interface{}
		err = json.Unmarshal(raw, &v)
		switch val := v.(type) {
		case []interface{}:
			if len(val) > 0 {
				s.other = append(s.other, val)
			}
		case string:
			if val != "" {
				s.other = append(s.other, val)
			}
		}
	}
	var typeErr *json.UnmarshalTypeError
	if s.shape == nil && errors.As(err, &typeErr) {
		field := structuredContentField
		if typeErr.Field != "" {
			field += "." + typeErr.Field
		}
		typeErr.Field = field
		s.shape = anomalyFromTypeError(typeErr)
	}
	return nil
}

// structuredContentField is the field's wire name, for receipts and findings.
const structuredContentField = "structuredContent"

// values returns what the field carries that a scanner can read, or nothing
// for an absent or empty field, a number, a boolean or null.
func (s StructuredContent) values() []interface{} {
	if len(s.object) == 0 {
		return s.other
	}
	return append([]interface{}{s.object}, s.other...)
}

// ScanStructuredContent walks a structuredContent JSON value and runs injection
// detection on every string leaf value. The structuredContent field (MCP
// 2025-06-18) carries typed structured results that are invisible to
// ScanToolCallResponse, which only processes text ContentItems. A malicious
// server can embed prompt-injection payloads in structuredContent field values
// to bypass the text-content scanner entirely.
//
// Taxonomy: unauthorized-execution/agentic-attacks/mcp-tool-outputschema-poisoning
func ScanStructuredContent(structured interface{}) StructuredContentScanResult {
	var result StructuredContentScanResult
	scanStructuredNode(&result, structured)
	result.Poisoned = len(result.Findings) > 0
	return result
}

// ScanStructuredContentRaw decodes a raw JSON object and delegates to
// ScanStructuredContent. It serves `_meta`, which every protocol version
// declares as an object, and returns an empty result for non-object JSON.
//
// UseNumber, and tolerate a type error, exactly as ScanNotificationMessage
// does: the leaves are interface{}, so a valid-but-unrepresentable number
// (1e400) beside the payload failed the decode and the whole `_meta` scan
// switched off (#4064, from the review of #4059). A number leaf is never
// scanned, so a json.Number in its place changes nothing else. A syntax
// error still fails open: the bytes are not JSON and the client will not
// act on them.
func ScanStructuredContentRaw(raw json.RawMessage) StructuredContentScanResult {
	if len(raw) == 0 {
		return StructuredContentScanResult{}
	}
	var obj map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			return StructuredContentScanResult{} // fail open on parse error
		}
	}
	return ScanStructuredContent(obj)
}

func scanStructuredNode(result *StructuredContentScanResult, v interface{}) {
	switch val := v.(type) {
	case string:
		var sub ResponseScanResult
		scanResponseText(&sub, val)
		// structuredContent leaves are prose the model reads exactly like a text
		// content item, so they inherit the response scanner's ASCII-only `\s`
		// exposure and need the same separator fold. Without this, a directive
		// whose spaces are U+00A0 fires nowhere: not here, and not in
		// ScanToolCallResponse, which never sees structured results at all.
		scanResponseSeparatorFolded(&sub, val)
		// Same reasoning one axis further: a structuredContent leaf disguised
		// with soft hyphens, blank fillers or Cyrillic confusables is invisible
		// to every other pass over this surface.
		scanResponseRenderRecovered(&sub, val)
		result.Findings = append(result.Findings, sub.Findings...)
	case map[string]interface{}:
		for _, child := range val {
			scanStructuredNode(result, child)
		}
	case []interface{}:
		for _, item := range val {
			scanStructuredNode(result, item)
		}
	}
}
