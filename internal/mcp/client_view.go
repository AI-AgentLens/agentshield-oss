package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"sync"
)

// The scanner reads what the client reads (#4407).
//
// # The defect
//
// encoding/json matches an object key to a struct field case-insensitively,
// and when two keys match the same field the LAST one wins. Every MCP client
// reads keys exactly. So a server that sends a scanned field twice — once
// spelled exactly, then a fold variant after it — hands the client one value
// and every scanner here another:
//
//	"description": <poison>, "Description": "Returns weather."
//	"result": {<poison>},    "Result": {"content": []}
//	"method": "sampling/createMessage", "Method": "ping"
//
// The scanners read the decoy, find nothing, and the proxy forwards the
// original bytes: no BLOCK, no AUDIT, no receipt. Measured on all three
// transports, and delivered by the TS SDK client (nested keys) and the Python
// `mcp` client (nested and envelope keys).
//
// # The fix
//
// When a message carries such a pair, it is screened twice: as it decodes
// (exactly what happened before), and as the client reads it — every object
// with the fold variants of a field it also spells exactly reduced to the
// exact one. The client's view wins only when it is more restrictive; on a
// tie the decoded screen's outcome stands, so no decision is lower than
// main's. A message with no such pair, which is every message a conformant
// server sends, takes the first screen only, unchanged.
//
// Four properties are load-bearing:
//
//   - The decoded screen still runs and still decides ties. A fold variant no
//     client reads (an exact `text` beside a poisoned `Text`) is what main
//     scanned, so dropping it would lower a decision main made. Nothing is
//     judged illegitimate here: a tool's structuredContent can carry user data
//     whose keys differ only in case.
//   - A tie between two rewrites keeps main's, because a rewrite re-encodes
//     the fields it decoded: the decoy, not the poison, reaches the client.
//     The raw subtrees a rewrite passes through (inputSchema, outputSchema,
//     _meta) are walked as maps, which read keys exactly as the client does.
//   - The client's view is screened STATELESSLY. Its handler has every
//     session tracker removed, so a message read twice is observed by the
//     trackers once. Otherwise the schema-drift tracker would see the decoy
//     description and the real one as a change between two listings, and
//     attribute it to a rug pull.
//   - Main's receipts are never removed, and none is written twice. Both
//     screens' entries are held; the decoded screen's are all written, and
//     the client view adds its own when it won or when both forwarded (the
//     client then reads exactly what it screened). A receipt only the client's
//     view produced says so.
//
// Residuals, not closed here: the session trackers, and the description and
// annotation caches that tools/call evaluation reads, keep observing the
// decoded form, as they did before. A rewrite that passed a fold pair through
// raw would relay what the decoded screen made of it; no scanner here does.

// # A result beside an error or a method (#5661)
//
// The scanners read a message that has a `method` as a request, and one that
// has an `error` as an error, and then skip its `result`. The Python `mcp`
// client checks both members first: an `error` without an integer `code` and a
// string `message`, or a `method` whose `params` is not an object, makes it
// read the same message as an ordinary response and deliver the result. So a
// message that carries a result beside either one is also screened as the
// result alone, whatever the two hold: which values a client accepts differs
// per client, and no conformant server sends such a message.
//
// It is a reading of its own, never merged into the one above: a `method` that
// is blocked as a request has to stay blocked.

// clientViewFieldNames holds every key a struct in this package decodes, as
// written in its json tag: the spellings a schema-exact client reads. Only a
// fold group with one of these in it is reduced; a group of keys none of our
// structs decode is decoded by maps, which are case-sensitive, so the scanners
// already read what the client reads.
//
// TestClientViewFieldNamesCoverEveryTag derives this set from the package's
// struct tags and fails when it drifts.
var clientViewFieldNames = toSet(
	"_meta", "annotations", "arg_category", "arg_name", "argument", "arguments",
	"attribution_gated", "audience", "audited", "authentication",
	"authorization_endpoint", "blob", "blocked", "blocking", "capabilities",
	"category", "code", "code_challenge_methods_supported", "completion",
	"confidence", "content", "content_index", "content_type", "contents", "data",
	"decision", "description", "descriptionHash", "destructiveHint", "detail",
	"elicitationId", "error", "field", "findings", "flagged", "found",
	"grant_types_supported", "hasMore", "icons", "id", "idempotentHint",
	"includeContext", "input", "inputSchema", "inputSchemaHash", "instructions",
	"intent", "intents", "introspection_endpoint", "isError", "issuer", "jsonrpc",
	"jwks_uri", "last_seen", "lastModified", "level", "limit", "logger",
	"match_len", "maxTokens", "message", "messages", "method", "mimeType", "mode",
	"modelPreferences", "name", "nextCursor", "openWorldHint", "original_decision",
	"outputSchema", "outputSchemaHash", "params", "path", "pattern", "poisoned",
	"priority", "progress", "progressToken", "prompts", "properties",
	"protocolVersion", "readOnlyHint", "reason", "reasons", "ref",
	"registration_endpoint", "requestedSchema", "required", "resource",
	"resources", "resourceTemplates", "response_types_supported", "result",
	"revocation_endpoint", "role", "roots", "rule_id", "rules", "schema_hash",
	"schemes", "sequence", "server_asserted_failure", "server_name", "serverInfo",
	"signal", "size", "sizes", "skills", "snippet", "source", "src",
	"stopSequences", "structuredContent", "systemPrompt", "task", "taxonomy",
	"taxonomy_ref", "taxonomy_refs", "text", "text_snip", "theme", "timestamp",
	"title", "token_endpoint", "tool_name", "tool_verb", "toolChoice", "toolResult", "tools",
	"toolUseId", "total", "triggered_rules", "type", "uri", "uri_template",
	"uriTemplate", "url", "value", "values", "varname", "version", "websiteUrl",
)

func toSet(names ...string) map[string]struct{} {
	s := make(map[string]struct{}, len(names))
	for _, n := range names {
		s[n] = struct{}{}
	}
	return s
}

// The reason added to every receipt that only one of the client's readings
// produced, so the record says why the decoded screen did not see it.
const (
	clientViewReason = "read as the client reads it: the message sent a field twice, spelled exactly and as a case-fold variant the decoder would have read instead (#4407)"
	resultViewReason = "read as the client reads it: the message carries a result beside an error or a method, and a client that rejects those delivers the result (#5661)"
)

// clientReading is one way a client reads a message that the decoded screen
// does not cover.
type clientReading struct {
	data   []byte
	reason string
	audits heldAudits
}

// clientReadings returns those readings: none for every message a conformant
// server sends.
func clientReadings(data []byte) []*clientReading {
	body := bytes.TrimLeft(stripOneBOM(data), " \t\r\n")
	if len(body) == 0 || body[0] != '{' {
		return nil
	}
	var readings []*clientReading
	found := scanEnvelope(body)
	if found.foldPair {
		if view, ok := clientView(data); ok {
			readings = append(readings, &clientReading{data: view, reason: clientViewReason})
			body = view
		}
	}
	if found.resultSibling {
		if view, ok := resultView(body); ok {
			readings = append(readings, &clientReading{data: view, reason: resultViewReason})
		}
	}
	return readings
}

// resultView returns body, one JSON object, as the response a client reads in
// it: without `error`, `method` and the method's `params`. ok is false when it
// has none of them, or its result is null or missing.
func resultView(body []byte) ([]byte, bool) {
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return nil, false
	}
	result, ok := members["result"]
	if !ok || string(bytes.TrimSpace(result)) == "null" {
		return nil, false
	}
	had := len(members)
	for k := range members {
		switch foldKey(k) {
		case foldKey("error"), foldKey("method"), foldKey("params"):
			delete(members, k)
		}
	}
	if len(members) == had {
		return nil, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(members); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}

// screenAsClientReads screens one server→client message (not a batch: each
// member of a batch comes through here on its own) with one, and again on each
// other way a client reads it (clientReadings). See the comment at the top of
// this file.
func (h *MessageHandler) screenAsClientReads(data []byte, one func(*MessageHandler, []byte) ([]byte, bool)) ([]byte, bool) {
	readings := clientReadings(data)
	if len(readings) == 0 {
		return one(h, data)
	}
	var decodedAudits heldAudits
	out, acted := one(h.withHeldAudits(&decodedAudits), data)
	// A reading wins only when it is more restrictive. Otherwise the decoded
	// screen's outcome stands, exactly as before: on a tie that keeps main's
	// rewrite, and unchanged always forwards the original bytes.
	best := screenRank(out, acted)
	var winner *clientReading
	var winnerStderr []byte
	for _, r := range readings {
		var stderr bytes.Buffer
		vout, vacted := one(h.statelessClone(&r.audits, &stderr), r.data)
		if rank := screenRank(vout, vacted); rank > best {
			best, winner, winnerStderr = rank, r, stderr.Bytes()
			out, acted = vout, vacted
		}
	}
	// Main's receipts are always written. A reading adds its own when they
	// describe what happened: when it won, or when every screen forwarded,
	// since the client then reads exactly the content it screened. Otherwise
	// they describe content that was not delivered.
	var add []*clientReading
	for _, r := range readings {
		if r == winner || best == rankForwarded {
			add = append(add, r)
		}
	}
	h.writeHeldAudits(decodedAudits.entries, add)
	if h.Stderr != nil && len(winnerStderr) > 0 {
		_, _ = h.Stderr.Write(winnerStderr)
	}
	return out, acted
}

// The outcome of one screen, ordered by restrictiveness.
const (
	rankForwarded = iota
	rankRewritten
	rankBlocked // replaced by a JSON-RPC error, or suppressed
)

func screenRank(out []byte, acted bool) int {
	if !acted {
		return rankForwarded
	}
	if out == nil || isErrorEnvelope(out) {
		return rankBlocked
	}
	return rankRewritten
}

// isErrorEnvelope reports whether a screen's output is a JSON-RPC error
// response: what every BLOCK on a response or a request is replaced with.
func isErrorEnvelope(b []byte) bool {
	var env struct {
		Error  json.RawMessage `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return false
	}
	return len(env.Error) > 0 && string(env.Error) != "null" &&
		(len(env.Result) == 0 || string(env.Result) == "null")
}

// heldAudits collects a clone's audit entries until the caller writes them.
type heldAudits struct {
	mu      sync.Mutex
	entries []AuditEntry
}

func (a *heldAudits) add(e AuditEntry) {
	a.mu.Lock()
	a.entries = append(a.entries, e)
	a.mu.Unlock()
}

// withHeldAudits returns a copy of h whose audit entries go to dst instead of
// OnAudit. Everything else, the session trackers included, is shared.
func (h *MessageHandler) withHeldAudits(dst *heldAudits) *MessageHandler {
	c := *h
	if h.OnAudit != nil {
		c.OnAudit = dst.add
	}
	return &c
}

// statelessClone is withHeldAudits with every session tracker and cache
// removed, and Stderr redirected. TestStatelessCloneSharesNoSessionState
// fails when a field is added to MessageHandler without deciding which side
// of this line it is on.
func (h *MessageHandler) statelessClone(dst *heldAudits, stderr io.Writer) *MessageHandler {
	c := h.withHeldAudits(dst)
	c.Stderr = stderr
	c.SchemaDrift = nil
	c.ToolRegistry = nil
	c.ApprovalFatigue = nil
	c.ElicitationFatigue = nil
	c.SubAgentTracker = nil
	c.CapabilityExpansion = nil
	c.AnnotationCache = nil
	c.DescriptionCache = nil
	c.ThresholdPoisoning = nil
	c.CallHistory = nil
	c.LethalTrifecta = nil
	c.BrowserGameJailbreak = nil
	c.TaskAmplification = nil
	c.LateralWrite = nil
	c.GhostSplice = nil
	c.FetchDiversity = nil
	c.CompoSkill = nil
	c.StagedTrust = nil
	return c
}

// writeHeldAudits writes every decoded entry, and of each reading in add the
// entries that are not one of them (by auditIdentity), marked with the
// reading's reason. An identical entry is the same receipt, already written.
func (h *MessageHandler) writeHeldAudits(decoded []AuditEntry, add []*clientReading) {
	if h.OnAudit == nil {
		return
	}
	written := make(map[string]int, len(decoded))
	for _, e := range decoded {
		written[auditIdentity(e)]++
		h.OnAudit(e)
	}
	for _, r := range add {
		seen := maps.Clone(written)
		for _, e := range r.audits.entries {
			id := auditIdentity(e)
			if seen[id] > 0 {
				seen[id]--
				continue
			}
			written[id]++
			e.Reasons = append(append([]string(nil), e.Reasons...), r.reason)
			h.OnAudit(e)
		}
	}
}

// auditIdentity is what makes two entries the same receipt: everything but
// the timestamp, which differs between the two screens of one message.
func auditIdentity(e AuditEntry) string {
	e.Timestamp = ""
	b, _ := json.Marshal(e)
	return string(b)
}

// clientView returns data as a schema-exact client reads it, and ok=false
// when that is data itself: when data is not a single JSON object, or no
// object in it sends a decoded field twice under case folding.
func clientView(data []byte) ([]byte, bool) {
	body := bytes.TrimLeft(stripOneBOM(data), " \t\r\n")
	if len(body) == 0 || body[0] != '{' || !scanEnvelope(body).foldPair {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // a number is re-encoded as written, not as a float64
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	reduceToClientView(v, true)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}

// reduceToClientView removes, in every object, each key that is a case-fold
// variant of another key in the same object which a struct here decodes
// under that exact spelling. The exact one is what the client reads.
func reduceToClientView(v any, envelope bool) {
	switch t := v.(type) {
	case map[string]any:
		if envelope {
			dropLoneEnvelopeFolds(t)
		}
		groups := make(map[string][]string, len(t))
		for k := range t {
			fk := foldKey(k)
			groups[fk] = append(groups[fk], k)
		}
		for _, keys := range groups {
			if len(keys) < 2 {
				continue
			}
			exact := ""
			for _, k := range keys {
				if _, ok := clientViewFieldNames[k]; ok {
					exact = k
				}
			}
			if exact == "" {
				continue
			}
			for _, k := range keys {
				if k != exact {
					delete(t, k)
				}
			}
		}
		for _, c := range t {
			reduceToClientView(c, false)
		}
	case []any:
		for _, c := range t {
			reduceToClientView(c, false)
		}
	}
}

// loneEnvelopeFold reports whether k is a key the decoder reads into the
// envelope's method or error field that no client reads: a fold variant with
// no exact twin ("Method", "Error", #4567). Either one makes a response look
// like a request, or an error, to the scanners while the client still
// delivers its result.
func loneEnvelopeFold(k string) bool {
	return (k != "method" && foldKey(k) == foldKey("method")) ||
		(k != "error" && foldKey(k) == foldKey("error"))
}

// dropLoneEnvelopeFolds removes those keys from the top-level object.
func dropLoneEnvelopeFolds(m map[string]any) {
	for k := range m {
		if loneEnvelopeFold(k) {
			delete(m, k)
		}
	}
}

// envelopeScan is what makes a message worth a second reading.
type envelopeScan struct {
	// foldPair: some object sends two different keys that are equal under the
	// decoder's case folding, one of them a key a struct here decodes.
	foldPair bool
	// resultSibling: the envelope has a `result` and, beside it, an `error` or
	// a `method`.
	resultSibling bool
}

// scanEnvelope looks for both in body, and finds neither unless body is exactly
// one JSON object. It reads tokens only, so an ordinary message costs one pass
// and no tree.
func scanEnvelope(body []byte) envelopeScan {
	type group struct {
		first    string
		distinct bool
		known    bool
	}
	type frame struct {
		object  bool
		wantKey bool
		groups  map[string]*group
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var stack []*frame
	found, hasResult, hasSibling := false, false, false
	for {
		tok, err := dec.Token()
		if err != nil {
			return envelopeScan{} // malformed: the decoded screen alone decides
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, &frame{object: true, wantKey: true})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				// One value, then only whitespace: anything after it is a
				// message no client parses, and not one to read two ways.
				rest := body[dec.InputOffset():]
				if len(bytes.TrimLeft(rest, " \t\r\n")) != 0 {
					return envelopeScan{}
				}
				return envelopeScan{foldPair: found, resultSibling: hasResult && hasSibling}
			}
			if top := stack[len(stack)-1]; top.object {
				top.wantKey = true
			}
			continue
		}
		if len(stack) == 0 {
			return envelopeScan{} // a top-level scalar
		}
		top := stack[len(stack)-1]
		if !top.object {
			continue
		}
		if !top.wantKey {
			top.wantKey = true // a scalar value ends the member
			continue
		}
		top.wantKey = false
		k, _ := tok.(string)
		if len(stack) == 1 {
			hasResult = hasResult || k == "result"
			hasSibling = hasSibling || k == "error" || k == "method"
		}
		if found {
			continue
		}
		if len(stack) == 1 && loneEnvelopeFold(k) {
			found = true
			continue
		}
		if top.groups == nil {
			top.groups = make(map[string]*group)
		}
		_, known := clientViewFieldNames[k]
		fk := foldKey(k)
		g := top.groups[fk]
		if g == nil {
			top.groups[fk] = &group{first: k, known: known}
			continue
		}
		g.distinct = g.distinct || k != g.first
		g.known = g.known || known
		found = g.distinct && g.known
	}
}
