package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
)

// AuditEntry records an MCP tool call decision for the audit log.
type AuditEntry struct {
	Timestamp      string                 `json:"timestamp"`
	ToolName       string                 `json:"tool_name"`
	Arguments      map[string]interface{} `json:"arguments,omitempty"`
	Decision       string                 `json:"decision"`
	Flagged        bool                   `json:"flagged,omitempty"`
	TriggeredRules []string               `json:"triggered_rules,omitempty"`
	Reasons        []string               `json:"reasons,omitempty"`
	Source         string                 `json:"source"`
	// ServerName identifies which MCP server received (or would have received) this call.
	// Populated from ProxyConfig.ServerName so audit consumers know the call target.
	ServerName string `json:"server_name,omitempty"`
	// TaxonomyRef links the audit event to a taxonomy entry.
	// Populated for Go-implemented intercepts (e.g. roots/list guard).
	TaxonomyRef string `json:"taxonomy_ref,omitempty"`
	// TaxonomyRefs are the decision's per-rule refs, from the evaluator's
	// result (#4734). MCP rules carry their taxonomy only on the wire (the
	// SaaS has no rule-id fallback for them), so a proxy entry without these
	// uploads as a receipt with no taxonomy. Read both fields through
	// AllTaxonomyRefs.
	TaxonomyRefs []string `json:"taxonomy,omitempty"`
	// Mode is the enforcement mode the proxy ran in ("enforce" or
	// "audit-only"). Set on tools/call records, the ones audit-only applies
	// to (#4337); empty when the proxy was given no mode.
	Mode string `json:"mode,omitempty"`
	// OriginalDecision is the decision enforce mode would have made, set when
	// audit-only mode downgraded it (#1952, #4337) — the shell hook's field,
	// under the same name. Empty when no downgrade happened.
	OriginalDecision string `json:"original_decision,omitempty"`
}

// AuditFunc is a callback for logging audit entries.
// The proxy calls this for every tools/call it intercepts.
type AuditFunc func(entry AuditEntry)

// ProxyConfig holds configuration for the MCP stdio proxy.
type ProxyConfig struct {
	// ServerCmd is the command to launch the real MCP server (e.g., "npx", "-y", "@modelcontextprotocol/server-filesystem").
	ServerCmd []string

	// Evaluator is the MCP policy evaluator.
	Evaluator *PolicyEvaluator

	// OnAudit is called for every intercepted tools/call decision.
	OnAudit AuditFunc

	// Stderr is where proxy diagnostic messages go. Defaults to os.Stderr.
	Stderr io.Writer

	// ServerName is the human-readable name of the downstream MCP server,
	// recorded in audit entries so consumers know the call target.
	// If empty, derived from ServerCmd by the caller.
	ServerName string

	// SchemaDriftCacheDir overrides the directory used for the schema drift cache.
	// When empty, defaults to ~/.agentshield. Set to t.TempDir() in tests to avoid
	// polluting the real cache and ensure test isolation.
	SchemaDriftCacheDir string

	// DataLabelScanner is an optional data label scanner for customer-defined PII patterns.
	// When nil, data label scanning is disabled.
	DataLabelScanner *DataLabelScanner

	// ManagedHost reports whether this machine is centrally managed; it shapes
	// only the BLOCK hint on stderr. The CLI passes enterprise.ManagedHost.
	// nil means unmanaged (#4321).
	ManagedHost func() bool

	// Mode is the enforcement mode (config.Config.Mode). "audit-only" forwards
	// a tools/call that would be blocked and records it as AUDIT with the
	// original decision (#4337); see MessageHandler.Mode. "" means enforce.
	Mode string

	// SelfProtectCommand is MessageHandler.SelfProtectCommand.
	SelfProtectCommand func(cmd string) (ruleID string, matched bool)
}

// Proxy is a transparent MCP stdio proxy that intercepts tools/call requests.
type Proxy struct {
	cfg       ProxyConfig
	handler   *MessageHandler
	serverCmd *exec.Cmd
	stderr    io.Writer
}

// NewProxy creates a new MCP stdio proxy with the given configuration.
func NewProxy(cfg ProxyConfig) *Proxy {
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	handler := newMessageHandler(cfg.Evaluator, cfg.OnAudit, stderr, cfg.ServerName, cfg.SchemaDriftCacheDir, cfg.DataLabelScanner, cfg.ManagedHost)
	handler.Mode = cfg.Mode
	handler.SelfProtectCommand = cfg.SelfProtectCommand
	return &Proxy{
		cfg:     cfg,
		stderr:  stderr,
		handler: handler,
	}
}

// Run starts the proxy: spawns the child MCP server, bridges stdin/stdout,
// and intercepts tools/call requests for policy evaluation.
// Blocks until both the client (stdin) and server process finish.
func (p *Proxy) Run() error {
	if len(p.cfg.ServerCmd) == 0 {
		return fmt.Errorf("no server command specified")
	}

	// Spawn the real MCP server as a child process.
	p.serverCmd = exec.Command(p.cfg.ServerCmd[0], p.cfg.ServerCmd[1:]...)
	p.serverCmd.Stderr = p.stderr

	serverStdin, err := p.serverCmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to create server stdin pipe: %w", err)
	}
	serverStdout, err := p.serverCmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to create server stdout pipe: %w", err)
	}

	if err := p.serverCmd.Start(); err != nil {
		return fmt.Errorf("failed to start MCP server: %w", err)
	}

	var wg sync.WaitGroup

	// Both proxy directions write to the client (stdout): the client→server
	// goroutine writes JSON-RPC error responses for blocked calls, while the
	// server→client goroutine writes the passthrough/scanned stream. Guard
	// stdout with a mutex so those writes cannot interleave and corrupt a
	// JSON-RPC frame. RunWithIO already wraps its client writer this way; Run()
	// previously passed raw os.Stdout to both goroutines (a data race).
	clientOut := &lockedWriter{w: os.Stdout}

	// Client → Proxy → Server (intercept tools/call)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = serverStdin.Close() }()
		p.proxyClientToServer(os.Stdin, serverStdin, clientOut)
	}()

	// Server → Proxy → Client (pass through)
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.proxyServerToClient(serverStdout, clientOut)
	}()

	wg.Wait()

	// Wait for the server process to exit.
	if err := p.serverCmd.Wait(); err != nil {
		return fmt.Errorf("MCP server exited with error: %w", err)
	}

	return nil
}

// proxyClientToServer reads JSON-RPC messages from the client (IDE),
// evaluates tools/call requests, and either forwards or blocks them.
func (p *Proxy) proxyClientToServer(clientReader io.Reader, serverWriter io.Writer, clientWriter io.Writer) {
	scanner := bufio.NewScanner(clientReader)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024) // up to 10MB per message

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		// JSON-RPC 2.0 batch request (JSON array): evaluate each item individually.
		// Block the entire batch if any item violates policy (fail-closed).
		if IsBatch(line) {
			msgs, err := ParseBatch(line)
			if err != nil {
				// Unparseable batch: nesting past the decoder limit is blocked,
				// anything else is forwarded with a receipt (#4158).
				if blocked, errResp := p.handler.ScreenParseFailure(parseTransportStdio, parseDirClientToServer, line, err); blocked {
					writeLineToWriter(clientWriter, errResp)
					continue
				}
				_, _ = fmt.Fprintf(p.stderr, "[AgentShield MCP] warning: failed to parse batch, forwarding: %v\n", err)
				writeLineToWriter(serverWriter, line)
				continue
			}
			blocked, batchResp := p.handler.HandleBatch(msgs)
			if blocked {
				writeLineToWriter(clientWriter, batchResp)
				continue
			}
			writeLineToWriter(serverWriter, line)
			continue
		}

		msg, kind, err := ParseMessage(line)
		if err != nil {
			// Can't parse: nesting past the decoder limit is blocked, anything
			// else is forwarded as-is (fail open) with a receipt (#4158).
			if blocked, errResp := p.handler.ScreenParseFailure(parseTransportStdio, parseDirClientToServer, line, err); blocked {
				writeLineToWriter(clientWriter, errResp)
				continue
			}
			_, _ = fmt.Fprintf(p.stderr, "[AgentShield MCP] warning: failed to parse message, forwarding: %v\n", err)
			writeLineToWriter(serverWriter, line)
			continue
		}

		if kind == KindToolCall {
			blocked, blockResp := p.handler.HandleToolCall(msg)
			if blocked {
				// Send JSON-RPC error back to client; don't forward to server
				writeLineToWriter(clientWriter, blockResp)
				continue
			}
		}

		if kind == KindResourceRead {
			blocked, blockResp := p.handler.HandleResourceRead(msg)
			if blocked {
				writeLineToWriter(clientWriter, blockResp)
				continue
			}
		}

		if kind == KindResourceSubscribe {
			blocked, blockResp := p.handler.HandleResourceSubscribe(msg)
			if blocked {
				writeLineToWriter(clientWriter, blockResp)
				continue
			}
		}

		if kind == KindPromptsGet {
			blocked, blockResp := p.handler.HandlePromptsGetRequest(msg)
			if blocked {
				writeLineToWriter(clientWriter, blockResp)
				continue
			}
		}

		if kind == KindCompletionComplete {
			blocked, blockResp := p.handler.HandleCompletionCompleteRequest(msg)
			if blocked {
				writeLineToWriter(clientWriter, blockResp)
				continue
			}
		}

		// tasks/get and tasks/result (SEP-1686 "Tasks" polling): recorded for
		// task-amplification burst detection, never blocked.
		if kind == KindTasksGet || kind == KindTasksResult {
			p.handler.HandleTaskPollRequest(msg)
		}

		// roots/list responses (client→server): intercept to detect overbroad root declarations.
		// The server sent a roots/list REQUEST; the client is now responding with root URIs.
		// We inspect the response before forwarding to catch privilege escalation attempts.
		if kind == KindResponse {
			if replacement := p.handler.HandleRootsListResponse(line); replacement != nil {
				writeLineToWriter(clientWriter, replacement)
				continue
			}
		}

		// Forward all non-blocked messages to the server
		writeLineToWriter(serverWriter, line)
	}
}

// proxyServerToClient reads messages from the MCP server, scans responses for
// poisoned content, and intercepts server-initiated requests/notifications,
// then forwards to the client.
//
// Performance: rather than running every response scanner on every message
// (each re-parsing the envelope), it parses the envelope once and routes
// responses to the single applicable scanner via DispatchServerResponse. See
// the safety invariant documented on that method.
func (p *Proxy) proxyServerToClient(serverReader io.Reader, clientWriter io.Writer) {
	scanner := bufio.NewScanner(serverReader)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()

		// A JSON-RPC batch array: every scanner rejects a non-object, and the
		// clients that read batches deliver each member as a message of its
		// own, so each member gets the screening a single line gets (#4070,
		// the HTTP proxy's filterBatch). A line that is not a non-empty array
		// takes the single-message path below.
		if out, hit, ok := filterBatch(line, p.screenServerMessage); ok {
			switch {
			case !hit:
				writeLineToWriter(clientWriter, line)
			case out != nil:
				writeLineToWriter(clientWriter, out)
			}
			continue
		}

		if out, acted := p.screenServerMessage(line); !acted {
			writeLineToWriter(clientWriter, line)
		} else if out != nil {
			writeLineToWriter(clientWriter, out)
		}
	}
}

// screenServerMessage screens one server-to-client message (a stdio line or
// one member of a batch) as it decodes and, when it sends a field twice under
// case folding, as the client reads it (#4407, client_view.go). acted is false
// when the message goes out as it came; (out, true) replaces it with out (a
// scanner's filtered form or a JSON-RPC error); (nil, true) suppresses it.
func (p *Proxy) screenServerMessage(line []byte) (out []byte, acted bool) {
	return p.handler.screenAsClientReads(line, p.screenServerLine)
}

// screenServerLine is one screen of screenServerMessage, through h.
func (p *Proxy) screenServerLine(h *MessageHandler, line []byte) (out []byte, acted bool) {
	msg, kind, err := ParseMessage(line)
	if err != nil {
		// Unparseable: nesting past the decoder limit is replaced by a
		// parse error, anything else is forwarded as-is (fail open) with a
		// receipt when the line is shaped like a message (#4158).
		if blocked, errResp := h.ScreenRelayedParseFailure(parseTransportStdio, parseDirServerToClient, line, err); blocked {
			return errResp, true
		}
		return nil, false
	}

	// Responses (id, no method): route to the single applicable scanner.
	if msg.Method == "" {
		if filtered := h.DispatchServerResponse(msg, line); filtered != nil {
			return filtered, true
		}
		return nil, false
	}

	// Server-initiated requests / notifications.
	switch kind {
	case KindSamplingCreateMessage:
		if blocked, blockResp := h.HandleSamplingCreateMessage(msg); blocked {
			return blockResp, true
		}
	case KindElicitationCreate:
		if blocked, blockResp := h.HandleElicitationCreate(msg); blocked {
			return blockResp, true
		}
	case KindNotification:
		// Drop notifications/message payloads containing injection patterns.
		// Notifications have no ID so we cannot send a JSON-RPC error back —
		// we simply suppress the notification to prevent it reaching the client.
		if h.HandleNotificationMessage(msg) {
			return nil, true
		}
		// Drop notifications/resources/updated if the URI matches a blocked resource.
		// A compromised server can redirect update notifications to credential paths.
		if h.HandleResourcesUpdatedNotification(msg) {
			return nil, true
		}
		// Record pending capability expansion check when server signals tool list changed.
		h.HandleToolsListChangedNotification(msg)
		// Drop notifications/progress if the message field contains injection patterns.
		// A compromised server can embed adversarial instructions in progress messages
		// that arrive without a prior tool call, bypassing argument-level scanning.
		if h.HandleProgressNotification(msg) {
			return nil, true
		}
	}
	return h.screenTaskNotification(msg)
}

// NOTE: evaluateToolCall, evaluateResourceRead, and filterToolsListResponse
// logic is now in handler.go (MessageHandler). The stdio Proxy delegates to
// p.handler for all message evaluation.

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

// writeLineToWriter writes a line followed by a newline to the writer.
func writeLineToWriter(w io.Writer, data []byte) {
	buf := make([]byte, 0, len(data)+1)
	buf = append(buf, data...)
	buf = append(buf, '\n')
	_, _ = w.Write(buf)
}

// RunWithIO is like Run but accepts explicit reader/writer for testability.
// It does NOT spawn a child process — the caller provides the server I/O.
// serverWriter should be an io.WriteCloser so the proxy can signal the server
// that the client is done (by closing its stdin).
func (p *Proxy) RunWithIO(clientReader io.Reader, clientWriter io.Writer, serverReader io.Reader, serverWriter io.WriteCloser) {
	var wg sync.WaitGroup
	// clientWriter is shared by both proxy directions; wrap it to avoid data races
	clientWriter = &lockedWriter{w: clientWriter}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = serverWriter.Close() }() // signal server that client is done
		p.proxyClientToServer(clientReader, serverWriter, clientWriter)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		p.proxyServerToClient(serverReader, clientWriter)
	}()

	wg.Wait()
}

// ArgumentsToJSON serializes tool arguments to a JSON string for logging.
func ArgumentsToJSON(args map[string]interface{}) string {
	if args == nil {
		return "{}"
	}
	data, err := json.Marshal(args)
	if err != nil {
		return "{}"
	}
	return string(data)
}
