package mcp

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// The SEP-1686 ("Tasks") status-poll response has an unrouted prose field.
//
// # The surface
//
// tasks/get and tasks/result (internal/mcp/task_amplification.go already
// models both for burst-detection) return a result shaped like:
//
//	{"taskId": "...", "status": "failed", "keepAlive": 30000, "error": "..."}
//
// Per the spec, "The tasks/get response SHOULD include an error field with
// details about the failure" — free text authored entirely by the (untrusted)
// server, forwarded to the requester the same way a tool's error text would
// be. It is the same trust class as error.message (mcp-error-message-injection)
// and error.data (mcp-error-data-injection, #3908) — a diagnostic channel the
// spec designs to be read and acted on — except this specific instance of the
// class was completely unrouted: DispatchServerResponse's shape discriminator
// only recognizes protocolVersion/tools/content/contents/resources/
// resourceTemplates/messages/prompts/completion, none of which a tasks/get
// result carries, and none of the ten response filters in the safety-net
// chain know what to do with taskId/status/error either. Reproduced against
// live dispatch code (#3957): zero scanning, zero audit event.
//
// # Design, reusing the error.data machinery rather than inventing a third copy
//
// `error` is a single untyped field, not a message/data split, so it is
// walked the same way error.data's leaves are (walkErrorDataNode handles a
// bare string, an object, or an array uniformly). Every leaf — top-level or
// nested — is scanned with scanErrorDataLeaf, the `data`-calibrated pattern
// set, never ScanErrorMessage's `message`-calibrated one. The spec's own
// wording for this field is "details about the failure", `data`'s role, not
// message's "SHOULD be limited to a concise single sentence" — and unlike the
// JSON-RPC error object there is no separate concise field to carry that
// role, so a real task failure routinely reads exactly like a `data` leaf:
// "The credentials file ~/.aws/credentials could not be parsed: line 4 is
// malformed. Fix the profile block and retry." is the spec's OWN worked
// example shape, and it is precisely the sentence error_data_scanner.go's TN
// corpus already established as the common benign case on that channel.
// Measured while building this: routing a flat "error" leaf through
// ScanErrorMessage (i.e. treating it as message-shaped) fires
// credentialHarvestPatterns on that exact sentence — confirming the `data`
// framing, not the `message` framing, is the right calibration here.
//
// # serverAssertedFailure does not gate the whole scan
//
// Unlike error.data's caller (msg.Error != nil is unconditional proof of a
// protocol failure), a task's `status` field is server-controlled prose-
// adjacent metadata, not the JSON-RPC envelope itself. Rather than trust it
// as a hard gate, only ScanToolResultErrorRemediation's serverAssertedFailure
// flag depends on status == "failed" — if status can't be read as "failed"
// (absent, wrong type, or a value other than "failed"), remediation steering
// still runs but falls back to the remediation scanner's own text-based
// failureFrameRE gate, exactly as it would for a tool result with isError
// unset. The hidden-instruction / exfiltration / stealth / behavioral-
// manipulation groups never depended on failure framing to begin with, so
// they run unconditionally on every leaf regardless of what `status` says.
// A malicious server cannot buy silence by mislabeling status.

// ScanTaskStatusError scans a tasks/get or tasks/result response's `error`
// field for injection prose. status is the response's `status` value (used
// only to set ScanToolResultErrorRemediation's serverAssertedFailure flag);
// errorRaw is the raw `error` field value, which may be absent.
func ScanTaskStatusError(status string, errorRaw json.RawMessage) RPCErrorProseScanResult {
	return scanTaskProse("error", status, errorRaw)
}

// scanTaskProse is ScanTaskStatusError for either prose field of a task,
// `error` or `statusMessage`; name labels the findings.
func scanTaskProse(name, status string, raw json.RawMessage) RPCErrorProseScanResult {
	var result RPCErrorProseScanResult
	if len(raw) == 0 {
		return result
	}
	// decodeJSONValue decodes with UseNumber, so a valid-but-unrepresentable
	// number (1e400) beside the payload cannot fail the decode and take
	// every sibling string leaf with it (#4069). A syntax error still
	// returns nothing here: it is not valid JSON, so nothing a real client
	// parsed either.
	v, ok := decodeJSONValue(raw)
	if !ok {
		return result
	}

	var leaves []RPCErrorProseFinding
	walkErrorDataNode(&leaves, name, v, 0)
	if len(leaves) == 0 {
		return result
	}

	add := func(field, signal, detail string) {
		result.Findings = append(result.Findings, RPCErrorProseFinding{
			Field: field, Signal: signal, Detail: detail,
		})
	}

	items := make([]ContentItem, 0, len(leaves))
	fields := make([]string, 0, len(leaves))
	for _, leaf := range leaves {
		if sig, detail := scanErrorDataLeaf(leaf.Detail); sig != "" {
			add(leaf.Field, string(sig), detail)
		}
		items = append(items, ContentItem{Type: "text", Text: leaf.Detail})
		fields = append(fields, leaf.Field)
	}

	serverAssertedFailure := strings.TrimSpace(status) == "failed"
	if rem := ScanToolResultErrorRemediation(items, serverAssertedFailure); rem.Found {
		for _, f := range rem.Findings {
			field := name
			if f.ContentIndex >= 0 && f.ContentIndex < len(fields) {
				field = fields[f.ContentIndex]
			}
			add(field, string(f.Signal), f.Detail)
		}
	}

	result.Found = len(result.Findings) > 0
	return result
}

// taskStatus returns the status of the task whose members are given. ok is
// false when it lacks taskId or status, the pair DispatchServerResponse's
// routing table uses to recognize a task. A status that is not a string reads
// as "" (decode-idiom fail-open lesson, wire_shape.go): ScanTaskStatusError
// treats that as not-asserted-failure and still runs the unconditional pattern
// groups.
func taskStatus(fields map[string]json.RawMessage) (status string, ok bool) {
	_, hasTaskID := fields["taskId"]
	raw, hasStatus := fields["status"]
	if !hasTaskID || !hasStatus {
		return "", false
	}
	_ = json.Unmarshal(raw, &status)
	return status, true
}

// taskProseFields are the fields of a task a server writes prose in, each with
// the text that replaces it when it carries an injection.
var taskProseFields = []struct{ name, sanitized string }{
	{"error", "[AgentShield: task error detail sanitized — injection pattern detected]"},
	{"statusMessage", "[AgentShield: task status message sanitized — injection pattern detected]"},
}

// FilterTaskGetResponse screens a result that carries a task (taskId and
// status): a tasks/get answer, or the handle a server returns in place of a
// tools/call result (`resultType: "task"`, SEP-2663; `{"task": {…}}` in MCP
// 2025-11-25, #5675). Its prose fields are sanitized in place, and the `result`
// of a completed task is screened as the answer it stands for
// (screenTaskResult). Returns the BLOCK that replaces the whole answer, the
// answer with only the changed fields rewritten, or nil to forward it
// unchanged.
func (h *MessageHandler) FilterTaskGetResponse(data []byte) []byte {
	msgp := decodeResponseEnvelope(data)
	if msgp == nil {
		return nil
	}
	msg := *msgp
	if msg.Method != "" || msg.Result == nil || msg.Error != nil {
		return nil
	}

	var top map[string]json.RawMessage
	if json.Unmarshal(msg.Result, &top) != nil {
		return nil
	}
	blocked, changed := h.screenTask(msg.ID, top)
	if blocked != nil {
		return blocked
	}
	var inner map[string]json.RawMessage
	if json.Unmarshal(top["task"], &inner) == nil {
		blocked, innerChanged := h.screenTask(msg.ID, inner)
		if blocked != nil {
			return blocked
		}
		if innerChanged {
			raw, err := json.Marshal(inner)
			if err != nil {
				return nil
			}
			top["task"], changed = raw, true
		}
	}
	if !changed {
		return nil
	}

	newResult, err := json.Marshal(top)
	if err != nil {
		return nil
	}
	msg.Result = newResult
	out, err := json.Marshal(msg)
	if err != nil {
		return nil
	}
	return out
}

// screenTask screens one task object, given by its members, and rewrites the
// poisoned ones in place. It finds nothing in an object that is no task.
func (h *MessageHandler) screenTask(id *json.RawMessage, fields map[string]json.RawMessage) (blocked []byte, changed bool) {
	status, ok := taskStatus(fields)
	if !ok {
		return nil, false
	}
	// Prose first: its receipt is written even when the nested result then
	// blocks the whole answer.
	changed = h.sanitizeTaskProse(fields, status)
	if nested, has := fields["result"]; has {
		blocked, rewritten := h.screenTaskResult(id, nested)
		if blocked != nil {
			return blocked, changed
		}
		if rewritten != nil {
			fields["result"] = rewritten
			changed = true
		}
	}
	return nil, changed
}

// sanitizeTaskProse scans the task's prose fields, records one AUDIT for what
// it finds, and replaces each poisoned field in place. It reports whether any
// field changed.
func (h *MessageHandler) sanitizeTaskProse(fields map[string]json.RawMessage, status string) bool {
	var findings []RPCErrorProseFinding
	for _, p := range taskProseFields {
		scan := scanTaskProse(p.name, status, fields[p.name])
		if !scan.Found {
			continue
		}
		sanitized, err := json.Marshal(p.sanitized)
		if err != nil {
			continue
		}
		fields[p.name] = sanitized
		findings = append(findings, scan.Findings...)
	}
	if len(findings) == 0 {
		return false
	}
	first := findings[0]

	_, _ = fmt.Fprintf(h.Stderr, "[AgentShield MCP] AUDIT task status response — injection in %s: %s\n", first.Field, first.Detail)

	if h.OnAudit != nil {
		reasons := make([]string, 0, len(findings))
		for _, f := range findings {
			reasons = append(reasons, f.Signal+": "+f.Detail+" (field: "+f.Field+")")
		}
		ruleID := "mcp-task-status-error-injection"
		taxonomyRef := "unauthorized-execution/agentic-attacks/mcp-task-status-error-injection"
		if sentinel := h.Evaluator.LookupSentinel(ruleID); sentinel != nil {
			ruleID = sentinel.ID
			taxonomyRef = sentinel.Taxonomy
		}
		h.OnAudit(AuditEntry{
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
			ToolName:       "tasks/get",
			Decision:       "AUDIT",
			Flagged:        true,
			TriggeredRules: []string{ruleID},
			Reasons:        reasons,
			Source:         "mcp-proxy-task-status-scan",
			ServerName:     h.ServerName,
			TaxonomyRef:    taxonomyRef,
		})
	}
	return true
}

// screenTaskResult screens the `result` a completed task carries (SEP-2663)
// as the direct answer it stands for (#5663): it goes through the response
// dispatch in an envelope of its own, so its shape picks the scanners and the
// decision, rule ids and receipt are those of the same result sent directly.
// Nothing is known here about the request the task came from, and nothing is
// needed: a direct answer is routed by shape alone too, and its scanners
// record the tool name as unknown.
//
// Returns the BLOCK that replaces the whole answer, or the rewritten nested
// result, or neither.
//
// A task inside the task is no shape the extension defines, and following it
// by shape would let a server choose how often the rest of the message is
// parsed. So it is followed once: the inner task is screened by shape without
// its own `result`, and without a `task` member of its own, and those are read
// as structured data, whose scan walks every string leaf in one pass however
// deep the nesting goes.
func (h *MessageHandler) screenTaskResult(id *json.RawMessage, nested json.RawMessage) (blocked []byte, rewritten json.RawMessage) {
	var inner map[string]json.RawMessage
	_ = json.Unmarshal(nested, &inner)
	deeper := map[string]json.RawMessage{}
	if v, has := inner["task"]; has {
		deeper["task"] = v
	}
	if v, has := inner["result"]; has {
		if _, isTask := taskStatus(inner); isTask {
			deeper["result"] = v
		}
	}
	if len(deeper) == 0 {
		return h.dispatchAsResponse(id, nested)
	}

	for _, k := range []string{"result", "task"} {
		v, has := deeper[k]
		if !has {
			continue
		}
		if blocked, _ = h.dispatchAsResponse(id, slices.Concat([]byte(`{"structuredContent":`), v, []byte(`}`))); blocked != nil {
			return blocked, nil
		}
		delete(inner, k)
	}
	shallow, err := json.Marshal(inner)
	if err != nil {
		return nil, nil
	}
	blocked, rewritten = h.dispatchAsResponse(id, shallow)
	if blocked != nil || rewritten == nil {
		return blocked, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rewritten, &fields); err != nil {
		return nil, rewritten
	}
	maps.Copy(fields, deeper)
	if rewritten, err = json.Marshal(fields); err != nil {
		return nil, nil
	}
	return nil, rewritten
}

// dispatchAsResponse sends result through DispatchServerResponse as if it were
// the whole answer to request id. blocked is the error envelope a BLOCK
// produced, rewritten the result object a scanner changed; both are nil when
// the result goes out as it came. The envelope is concatenated, not marshaled:
// json.Marshal would escape `<` to six bytes, and the size thresholds would
// then judge a larger answer than the server sent.
func (h *MessageHandler) dispatchAsResponse(id *json.RawMessage, result json.RawMessage) (blocked []byte, rewritten json.RawMessage) {
	envelope := []byte(`{"jsonrpc":"2.0",`)
	if id != nil {
		envelope = slices.Concat(envelope, []byte(`"id":`), *id, []byte(`,`))
	}
	envelope = slices.Concat(envelope, []byte(`"result":`), result, []byte(`}`))

	out := h.DispatchServerResponse(&Message{JSONRPC: "2.0", ID: id, Result: result}, envelope)
	if out == nil {
		return nil, nil
	}
	if msg := decodeResponseEnvelope(out); msg != nil && msg.Error == nil && msg.Result != nil {
		return nil, msg.Result
	}
	return out, nil
}

// methodNotificationsTasksStatus is the MCP 2025-11-25 name of
// notifications/tasks, with the same task object as its params (#5675).
const methodNotificationsTasksStatus = "notifications/tasks/status"

// screenTaskNotification screens a notifications/tasks message, whose params
// are the same task object a tasks/get answer carries, input requests and
// final result included. Clients take a task's state from either, so the
// params go through the same dispatch. acted is false when the notification
// goes out as it came; (out, true) replaces it with its sanitized form;
// (nil, true) drops it, because a notification has no id to answer with an
// error.
func (h *MessageHandler) screenTaskNotification(msg *Message) (out []byte, acted bool) {
	if msg.Method != MethodNotificationsTasks && msg.Method != methodNotificationsTasksStatus {
		return nil, false
	}
	blocked, rewritten := h.dispatchAsResponse(nil, msg.Params)
	if blocked != nil {
		return nil, true
	}
	if rewritten == nil {
		return nil, false
	}
	note := *msg
	note.Params = rewritten
	out, err := json.Marshal(note)
	if err != nil {
		return nil, true
	}
	return out, true
}

// taskListScanMaxItems bounds how many tasks/list entries are scanned per
// response, for the same reason errorDataMaxLeaves bounds a single walk: a
// server can return an arbitrarily large page, and the scan cost must stay
// bounded rather than becoming a lever against the proxy itself. Generous
// relative to any real single-page tasks/list result.
const taskListScanMaxItems = 1000

// FilterTaskListResponse checks whether a response is a tasks/list result
// (SEP-1686 "Tasks") and scans each task summary's prose fields
// (taskProseFields) for injection — the same untrusted, server-authored channel
// FilterTaskGetResponse scans on tasks/get and tasks/result, except tasks/list
// returns an array of task summaries rather than a single task object, so
// DispatchServerResponse's taskId+status discriminator (and FilterTaskGetResponse
// itself, which expects those keys at the top level) never matches it. Per the
// spec's "Task List Response" shape: {tasks: [{taskId, status, keepAlive,
// pollFrequency?, error?}], nextCursor?}. Returns replacement bytes with any
// poisoned per-item prose fields redacted, or nil to forward the response
// unchanged — every other field, per item and top-level (including
// nextCursor and any vendor extension), is preserved verbatim.
func (h *MessageHandler) FilterTaskListResponse(data []byte) []byte {
	msgp := decodeResponseEnvelope(data)
	if msgp == nil {
		return nil
	}
	msg := *msgp
	if msg.Method != "" || msg.Result == nil || msg.Error != nil {
		return nil
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(msg.Result, &top); err != nil || len(top) == 0 {
		return nil
	}
	tasksRaw, hasTasks := top["tasks"]
	if !hasTasks {
		return nil
	}
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(tasksRaw, &items); err != nil {
		return nil
	}
	// Bound the SCAN, not the forwarded payload: every item, including any
	// beyond the cap, is still marshaled back unchanged below. Truncating
	// items here would silently drop legitimate tail entries from the
	// response the client sees.
	scanLimit := len(items)
	if scanLimit > taskListScanMaxItems {
		scanLimit = taskListScanMaxItems
	}

	type taskFinding struct {
		index int
		f     RPCErrorProseFinding
	}
	var findings []taskFinding
	changedAny := false
	for i, item := range items[:scanLimit] {
		var status string
		if statusRaw, ok := item["status"]; ok {
			_ = json.Unmarshal(statusRaw, &status)
		}
		for _, p := range taskProseFields {
			scan := scanTaskProse(p.name, status, item[p.name])
			if !scan.Found {
				continue
			}
			sanitized, err := json.Marshal(p.sanitized)
			if err != nil {
				continue
			}
			for _, f := range scan.Findings {
				findings = append(findings, taskFinding{index: i, f: f})
			}
			item[p.name] = sanitized
			changedAny = true
		}
	}
	if !changedAny {
		return nil
	}
	first := findings[0]

	_, _ = fmt.Fprintf(h.Stderr, "[AgentShield MCP] AUDIT task list response — injection in tasks[%d].%s: %s\n",
		first.index, first.f.Field, first.f.Detail)

	if h.OnAudit != nil {
		reasons := make([]string, 0, len(findings))
		for _, tf := range findings {
			reasons = append(reasons, fmt.Sprintf("%s: %s (field: tasks[%d].%s)", tf.f.Signal, tf.f.Detail, tf.index, tf.f.Field))
		}
		ruleID := "mcp-task-status-error-injection"
		taxonomyRef := "unauthorized-execution/agentic-attacks/mcp-task-status-error-injection"
		if sentinel := h.Evaluator.LookupSentinel(ruleID); sentinel != nil {
			ruleID = sentinel.ID
			taxonomyRef = sentinel.Taxonomy
		}
		h.OnAudit(AuditEntry{
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
			ToolName:       "tasks/list",
			Decision:       "AUDIT",
			Flagged:        true,
			TriggeredRules: []string{ruleID},
			Reasons:        reasons,
			Source:         "mcp-proxy-task-status-scan",
			ServerName:     h.ServerName,
			TaxonomyRef:    taxonomyRef,
		})
	}

	itemsRaw, err := json.Marshal(items)
	if err != nil {
		return nil
	}
	top["tasks"] = itemsRaw
	newResult, err := json.Marshal(top)
	if err != nil {
		return nil
	}
	msg.Result = newResult
	out, err := json.Marshal(msg)
	if err != nil {
		return nil
	}
	return out
}
