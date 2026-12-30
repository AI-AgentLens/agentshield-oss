package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// The TS SDK turns parts of an HTTP answer into the text of the error callTool
// rejects with, and a host reports that text to the model. It is the same
// channel as a JSON-RPC error.message, which FilterErrorResponse scans, with the
// message taken off. Three parts reach it: the body of a non-2xx answer (#4408),
// the Content-Type of a 2xx answer that is neither JSON nor a stream, and an
// envelope key the strict schema does not know (#5624). A hit is replaced with
// neutral text and recorded; a clean one stays receipt-free, as the mediation
// doc's design decision #2 says.

// screenErrorStatusBody scans the body of a non-2xx answer as the relay is about
// to send it. The client quotes the whole body whatever its shape, so it runs
// after the message filters: a real JSON-RPC error keeps its own rewrite, and
// anything they left is read here. The text scan is uncapped on purpose: a length
// cap is a bypass. It reports whether the reply has already been written.
func (hp *HTTPProxy) screenErrorStatusBody(w http.ResponseWriter, resp *http.Response, body []byte) bool {
	if !isErrorStatus(resp.StatusCode) {
		return false
	}
	signal, detail := scanErrorStatusBody(body)
	if signal == "" {
		return false
	}
	hp.handler.auditErrorText(signal, detail, fmt.Sprintf("http %d body", resp.StatusCode))
	neutral := []byte(fmt.Sprintf("Upstream error (HTTP %d) [AgentShield: error body sanitized — injection pattern detected]", resp.StatusCode))
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	hp.writeJSONResponse(w, resp, neutral, true)
	return true
}

func isErrorStatus(status int) bool { return status < 200 || status >= 300 }

// scanErrorStatusBody reads a JSON body the way error.data is read: naming a
// credential is ordinary in a REST error ("Provide your API key"), so only text
// that tells the reader to do something counts, and each string is read on its
// own. Anything else is one text.
func scanErrorStatusBody(body []byte) (signal, detail string) {
	if !looksLikeJSONRPCPayload(body) {
		sig, d := ScanErrorMessage(string(body))
		return string(sig), d
	}
	texts, ok := jsonStrings(stripOneBOM(body))
	if !ok || len(texts) > errorDataMaxLeaves {
		texts = []string{string(body)}
	}
	items := make([]ContentItem, 0, len(texts))
	for _, text := range texts {
		if sig, d := scanErrorDataLeaf(text); sig != "" {
			return string(sig), d
		}
		items = append(items, ContentItem{Type: "text", Text: text})
	}
	if rem := ScanToolResultErrorRemediation(items, true); rem.Found {
		return string(rem.Findings[0].Signal), rem.Findings[0].Detail
	}
	return "", ""
}

// jsonStrings returns every string of a JSON document, decoded: keys too, and
// each value of a repeated key, since the client quotes the document as sent. ok
// is false when body is not exactly one document.
func jsonStrings(body []byte) (out []string, ok bool) {
	if !json.Valid(body) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return out, err == io.EOF
		}
		if text, isString := tok.(string); isString {
			out = append(out, text)
		}
	}
}

// screenContentType replaces a Content-Type value that carries a directive with
// its bare media type.
func (hp *HTTPProxy) screenContentType(h http.Header) {
	sent := h.Get("Content-Type")
	signal, detail := scanErrorDataLeaf(sent)
	if signal == "" {
		return
	}
	hp.handler.auditErrorText(string(signal), detail, "http Content-Type")
	bare := mediaTypeOf(sent)
	if again, _ := scanErrorDataLeaf(bare); again != "" {
		bare = "application/octet-stream"
	}
	h.Set("Content-Type", bare)
}

// screenEnvelopeKeys returns a neutral error in place of a message whose envelope
// has an undeclared key carrying a directive, or nil. A declared member is left to
// the message filters.
func (h *MessageHandler) screenEnvelopeKeys(body []byte) []byte {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) != nil {
		return nil
	}
	for key := range envelope {
		signal, detail := scanErrorDataLeaf(key)
		if signal == "" {
			continue
		}
		h.auditErrorText(string(signal), detail, "envelope key")
		var id *json.RawMessage
		if raw, ok := envelope["id"]; ok {
			id = &raw
		}
		neutral, err := NewErrorResponse(id, -32603, "[AgentShield: response sanitized — injection pattern detected in the message envelope]")
		if err != nil {
			return nil
		}
		return neutral
	}
	return nil
}

func (h *MessageHandler) auditErrorText(signal, detail, field string) {
	reason := fmt.Sprintf("%s: %s (field: %s)", signal, detail, field)
	_, _ = fmt.Fprintf(h.Stderr, "[AgentShield MCP-HTTP] AUDIT error text — injection: %s\n", reason)
	if h.OnAudit == nil {
		return
	}
	rule := "mcp-error-message-injection"
	if s := h.Evaluator.LookupSentinel(rule); s != nil {
		rule = s.ID
	}
	h.OnAudit(AuditEntry{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		ToolName:       "error-response",
		Decision:       "AUDIT",
		Flagged:        true,
		TriggeredRules: []string{rule},
		Reasons:        []string{reason},
		Source:         "mcp-proxy-error-scan",
		ServerName:     h.ServerName,
		TaxonomyRef:    "unauthorized-execution/agentic-attacks/mcp-error-message-injection",
	})
}
