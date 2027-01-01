package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/assembly"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/config"
	"github.com/AI-AgentLens/agentshield/internal/enterprise"
	"github.com/AI-AgentLens/agentshield/internal/logger"
	"github.com/AI-AgentLens/agentshield/internal/mcp"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/policy/remediation"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// Options configures a Server. Zero values resolve to the same defaults the
// IDE hook uses (~/.agentshield/*), so a bare `shield-server` evaluates with
// exactly the ruleset a local install would.
type Options struct {
	PolicyPath    string // shell policy override; skips disk packs like `check --policy` (#3030)
	MCPPolicyPath string // MCP policy override
	LogPath       string // audit log path override
	Mode          string // enforce | audit-only
	Token         string // static bearer token for /v1/*; empty means loopback-only (enforced in main)
	Version       string
}

// Server holds everything loaded once at startup. config.Load re-reads
// ~/.agentshield/agentshield.yaml + policy.yaml from disk and mkdirs the
// config dir on every call, so it must run exactly once here — not
// per-request the way the one-shot CLI surfaces do.
//
// Concurrency: one *policy.Engine built via NewEngineWithAnalyzers is shared
// across requests. That path is read-only after construction (regex caches
// are fully precompiled in the constructors; IntentClassifier memoization is
// per-evaluation). The regex-FALLBACK engine path (nil registry) is NOT
// goroutine-safe — never construct this server around it.
type Server struct {
	engine      *policy.Engine
	mcpEval     *mcp.PolicyEvaluator
	sessions    *sessionStore
	audit       logger.Logger // nil when the audit log could not be opened
	token       string
	mode        string
	version     string
	degraded    bool
	failedPacks []string
	warnings    []string
	// shellPolicy is what the merged shell policy says about tool calls,
	// which loadShellEngine records for loadMCPEvaluator: the customer's
	// protected_paths among its patterns apply to tool-call file-path
	// arguments (#4645), and its disable_rules switch tool-call rules off
	// (#5001), exactly the list the shell engine applies.
	shellPolicy policy.ToolCallInputs
	// maxParseDepth is the analyzer's max_parse_depth, which also bounds the
	// PowerShell lane's nested interpreters (ADR-001 D6).
	maxParseDepth int
	// failClosed is this server's own managed.json fail_closed, read once at
	// startup: a request it refuses is then a BLOCK (ADR-073). It says nothing
	// about the client's host.
	failClosed bool
}

// NewServer loads config, shell policy, MCP policy, and the audit logger —
// mirroring the IDE hook's load order so a remote verdict matches what the
// same command would get from a local install (the same faithful-predictor
// contract `agentshield check` keeps, #1952/#3030).
func NewServer(opts Options) (*Server, error) {
	// opts.Mode is rung 1 of config.Load's mode resolution, so cfg.Mode is
	// already the mode in force, normalised: an unrecognised --mode enforces
	// with a stderr warning, and is reported as "enforce". It used to be
	// overwritten here with the raw flag, so an unrecognised value enforced
	// but every verdict and /healthz reported the typo as the mode (#4356).
	cfg, err := config.Load(opts.PolicyPath, opts.LogPath, opts.Mode)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	s := &Server{
		sessions: newSessionStore(),
		token:    opts.Token,
		mode:     cfg.Mode,
		version:  opts.Version,

		failClosed: cfg.Managed != nil && cfg.Managed.FailClosed,
	}

	if err := s.loadShellEngine(cfg, opts.PolicyPath); err != nil {
		return nil, err
	}
	s.loadMCPEvaluator(cfg, opts.MCPPolicyPath)

	// Audit logging is best-effort: an unwritable log degrades evidence, not
	// enforcement (fail-safe defaults). The handler reports degradation via
	// /healthz instead of refusing verdicts.
	if audit, err := logger.New(cfg.LogPath); err != nil {
		s.warnings = append(s.warnings, fmt.Sprintf("audit log %s unavailable (%v); evaluations will NOT be recorded", cfg.LogPath, err))
	} else {
		s.audit = audit
	}

	s.degraded = len(s.failedPacks) > 0
	return s, nil
}

// loadShellEngine mirrors internal/cli/check.go loadCheckPolicy — kept in
// lock-step by hand because those helpers are deliberately unexported and
// importing internal/cli would drag the whole cobra CLI in via its init()s.
func (s *Server) loadShellEngine(cfg *config.Config, policyOverride string) error {
	basePath := policyOverride
	if basePath == "" {
		basePath = cfg.PolicyPath
	} else if _, err := os.Stat(basePath); err != nil {
		// The operator named the file; a typo must surface, not fall back.
		return fmt.Errorf("policy file %s not found: %w", basePath, err)
	}

	pol, err := policy.Load(basePath)
	if err != nil {
		return fmt.Errorf("load policy %s: %w", basePath, err)
	}

	pol, embeddedInfos, _ := policy.LoadEmbeddedShellPacks(pol)

	// #3030: an explicit --policy skips machine-local disk packs so the named
	// file cannot be shadowed by a stale deployed copy of the same rule.
	var diskInfos []policy.PackInfo
	if policyOverride == "" {
		packsDir := filepath.Join(cfg.ConfigDir, "packs")
		if merged, infos, err := policy.LoadPacks(packsDir, pol); err == nil && merged != nil {
			pol = merged
			diskInfos = infos
		}
	}
	for _, fp := range append(policy.FailedPacks(embeddedInfos), policy.FailedPacks(diskInfos)...) {
		s.failedPacks = append(s.failedPacks, fp.Path)
		s.warnings = append(s.warnings, fmt.Sprintf("pack %q failed to parse — its rules are NOT loaded: %v", fp.Path, fp.LoadError))
	}

	engine, err := assembly.ShellEngine(pol, cfg.Analyzer.MaxParseDepth, cfg.Mode, assembly.DryRun(cfg.Analyzer.DryRun),
		assembly.FailClosed(s.failClosed))
	if err != nil {
		return fmt.Errorf("create policy engine: %w", err)
	}
	s.engine = engine
	// The list the shell engine above applies, so the tool-call evaluator
	// applies the same one. Like loadCheckPolicy, this load has no
	// managed-host check, so a managed host's local list counts here on both
	// sides (#5001: mirrored, not fixed; the hook ignores it).
	s.shellPolicy = pol.ForToolCalls()
	s.maxParseDepth = cfg.Analyzer.MaxParseDepth
	return nil
}

// loadMCPEvaluator mirrors internal/cli/mcp_policy.go loadDeployedMCPPolicy:
// user policy → embedded community packs → ~/.agentshield/mcp-packs → legacy
// packs/mcp (only when the disk layer is empty), deduped by pack name so a
// pre-2026-04 on-disk copy of a community pack cannot double-fire (#1628).
// Fail-safe: soft errors become warnings, embedded rules always enforce.
func (s *Server) loadMCPEvaluator(cfg *config.Config, policyOverride string) {
	policyFile := policyOverride
	if policyFile == "" {
		policyFile = filepath.Join(cfg.ConfigDir, mcp.DefaultMCPPolicyFile)
	}

	mcpPolicy := mcp.DefaultMCPPolicy()
	if loadedPolicy, err := mcp.LoadMCPPolicy(policyFile); err != nil {
		if !os.IsNotExist(err) {
			s.warnings = append(s.warnings, fmt.Sprintf("MCP policy %s could not be parsed (%v); using embedded community rules", policyFile, err))
		}
	} else {
		mcpPolicy = loadedPolicy
	}

	mcpPolicy, embedded, _ := mcp.LoadEmbeddedMCPPacks(mcpPolicy)
	loadedNames := map[string]bool{}
	for _, p := range embedded {
		loadedNames[p.Name] = true
	}
	for _, fp := range mcp.FailedMCPPacks(embedded) {
		s.failedPacks = append(s.failedPacks, fp.Path)
	}

	packsDir := filepath.Join(cfg.ConfigDir, mcp.DefaultMCPPacksDir)
	legacyDir := filepath.Join(cfg.ConfigDir, "packs", "mcp")
	var disk []mcp.MCPPackInfo
	if merged, infos, err := mcp.LoadMCPPacksExcluding(packsDir, mcpPolicy, loadedNames); err != nil {
		s.warnings = append(s.warnings, fmt.Sprintf("MCP packs dir %s could not be read (%v); skipping disk packs", packsDir, err))
	} else if merged != nil {
		mcpPolicy = merged
		disk = infos
		for _, p := range infos {
			loadedNames[p.Name] = true
		}
	}
	if len(disk) == 0 && legacyDir != packsDir {
		if merged, _, err := mcp.LoadMCPPacksExcluding(legacyDir, mcpPolicy, loadedNames); err == nil && merged != nil {
			mcpPolicy = merged
		}
	}

	// Enforce mode (""): evaluateMCP adds the value_limits pass after the
	// evaluator returns and applies s.mode to the final verdict, as the MCP
	// proxies do. An evaluator in audit-only mode would downgrade its own
	// BLOCK first and let a value-limit BLOCK through undowngraded (#4356).
	//
	// The shell policy loadShellEngine loaded supplies the customer's
	// protected_paths, so /v1/evaluate blocks a tool call naming one exactly
	// as the hook's tool path does (#4645), and its disable_rules (#5001).
	// NewServer runs loadShellEngine first.
	s.mcpEval = assembly.MCPEvaluator(mcpPolicy, s.shellPolicy, "")
}

// Close releases the audit logger. Safe on a nil logger.
func (s *Server) Close() {
	if s.audit != nil {
		_ = s.audit.Close()
	}
}

// --- HTTP surface -----------------------------------------------------------

// evaluateRequest is the /v1/evaluate wire format, v1. Additive changes only:
// this schema is the seam every thin client (curl hook, CI wrapper, gateway
// callout) builds against. Exactly one of Command / ToolName must be set —
// mirroring how the IDE hook branched shell vs MCP on tool name before the
// routing table, and how a server without the table still routes.
//
// Route is the routing key (ADR-001 step 2): with it, the request is read by
// the lane its shape always took here and by the lanes of the local hook's
// row (routing.go), and Arguments carries the tool's whole input even when
// Command is set. Without it, the request decides exactly as it did before
// the key existed.
//
// AgentID / SessionID / Principal are carried from day one (identity plane,
// issue #3111): the server side is exactly where identity data appears, and
// retrofitting it onto an evidence schema later is brutal.
type evaluateRequest struct {
	Route           *routeKey               `json:"route,omitempty"`
	Command         string                  `json:"command,omitempty"`
	Cwd             string                  `json:"cwd,omitempty"`
	ToolName        string                  `json:"tool_name,omitempty"`
	Arguments       map[string]interface{}  `json:"arguments,omitempty"`
	ToolDescription string                  `json:"tool_description,omitempty"`
	SessionID       string                  `json:"session_id,omitempty"`
	AgentID         string                  `json:"agent_id,omitempty"`
	Principal       string                  `json:"principal,omitempty"`
	Source          string                  `json:"source,omitempty"`
	RequestID       string                  `json:"request_id,omitempty"`
	ToolCallID      string                  `json:"tool_call_id,omitempty"`
	Identity        *logger.IdentityContext `json:"identity,omitempty"`
}

type evaluateResponse struct {
	Decision         string   `json:"decision"`
	Rules            []string `json:"rules,omitempty"`
	Reasons          []string `json:"reasons,omitempty"`
	Taxonomy         []string `json:"taxonomy,omitempty"`
	Explanation      string   `json:"explanation,omitempty"`
	OriginalDecision string   `json:"original_decision,omitempty"`
	Remediation      string   `json:"remediation,omitempty"`
	Mode             string   `json:"mode"`
	Degraded         bool     `json:"degraded"`
	SessionID        string   `json:"session_id,omitempty"`
	// Notes: where evaluation excused a match or knowingly gave up (#3995).
	// Omitted when empty. Carried to the server's own audit log too.
	Notes []analyzer.Note `json:"notes,omitempty"`
}

// auditNotes is the server-side twin of cli.auditNotes: nil in, nil out.
func auditNotes(ns []analyzer.Note) []logger.Note {
	if len(ns) == 0 {
		return nil
	}
	out := make([]logger.Note, 0, len(ns))
	for _, n := range ns {
		out = append(out, logger.Note{Kind: n.Kind, Rule: n.Rule, Detail: n.Detail})
	}
	return out
}

type healthResponse struct {
	Status      string   `json:"status"`
	Version     string   `json:"version"`
	Mode        string   `json:"mode"`
	Degraded    bool     `json:"degraded"`
	FailedPacks []string `json:"failed_packs,omitempty"`
}

// Handler returns the routed HTTP handler. /healthz is unauthenticated (it
// leaks only load state, and probes need it); everything under /v1/ requires
// the bearer token when one is configured.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.Handle("/v1/evaluate", s.requireAuth(http.HandlerFunc(s.handleEvaluate)))
	return mux
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	if s.token == "" {
		return next // loopback-only operation, enforced at startup
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, prefix) ||
			subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, prefix)), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing bearer token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	writeJSON(w, http.StatusOK, healthResponse{
		Status:      "ok",
		Version:     s.version,
		Mode:        s.mode,
		Degraded:    s.degraded,
		FailedPacks: s.failedPacks,
	})
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}

	req, err := decodeEvaluateRequest(http.MaxBytesReader(w, r.Body, 4<<20), s.failClosed)
	if err != nil {
		s.refuse(w, r, req, fmt.Errorf("invalid JSON: %w", err))
		return
	}
	if (req.Command == "") == (req.ToolName == "") {
		s.refuse(w, r, req, errors.New("exactly one of command or tool_name must be set"))
		return
	}
	routed, err := routeRequest(req)
	if err != nil {
		s.refuse(w, r, req, fmt.Errorf("invalid route: %w", err))
		return
	}

	var resp evaluateResponse
	rec, ok := req, false
	if routed != nil {
		resp, rec, ok = s.evaluateRouted(req, routed)
	}
	if !ok {
		// Today's path: a request with no key.
		rec = req
		if req.Command != "" {
			resp = s.evaluateShell(req)
		} else {
			resp = s.evaluateMCP(req)
		}
	}
	resp.Mode = s.mode
	resp.Degraded = s.degraded
	resp.SessionID = req.SessionID

	s.logAudit(rec, resp)
	writeJSON(w, http.StatusOK, resp)
}

// decodeEvaluateRequest reads one request. A number that is valid JSON but does
// not fit a float64 (1e400, a 400-digit integer) becomes the text it was sent
// as: it is one argument's value, and must not keep the whole call from being
// evaluated (#4996). On an error the request holds what was read before it.
//
// strict refuses a request with anything after its JSON value. Without it the
// rest is ignored, as it always was: a refusal there would let the call run.
func decodeEvaluateRequest(body io.Reader, strict bool) (evaluateRequest, error) {
	var req evaluateRequest
	data, err := io.ReadAll(body)
	var tooLarge *http.MaxBytesError
	if err != nil && !errors.As(err, &tooLarge) {
		return req, fmt.Errorf("%w: %w", errUnfinishedRequest, err)
	}
	if err != nil {
		return req, err
	}
	decodeErr := json.NewDecoder(bytes.NewReader(data)).Decode(&req)
	if strict && decodeErr == nil && !json.Valid(data) {
		return req, errors.New("more data after the request")
	}
	var typeErr *json.UnmarshalTypeError
	if !errors.As(decodeErr, &typeErr) {
		return req, decodeErr
	}
	var lenient evaluateRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&lenient) != nil || strict && !json.Valid(data) {
		return req, decodeErr
	}
	for k, v := range lenient.Arguments {
		lenient.Arguments[k] = numbersThatFit(v)
	}
	return lenient, nil
}

// numbersThatFit turns every json.Number in v into the float64 an ordinary
// decode gives, or into its text when it has none.
func numbersThatFit(v interface{}) interface{} {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return t.String()
		}
		return f
	case map[string]interface{}:
		for k, e := range t {
			t[k] = numbersThatFit(e)
		}
	case []interface{}:
		for i, e := range t {
			t[i] = numbersThatFit(e)
		}
	}
	return v
}

// errUnfinishedRequest is a request whose body never arrived whole: its client
// left, or the connection broke or timed out.
var errUnfinishedRequest = errors.New("the request did not arrive whole")

// refuse answers a request the server cannot evaluate, and records it (#4996).
//
// Without fail_closed the answer is a 400. A client that fails open lets the
// call run, so the record is the only evidence that it ran unchecked. The rule
// and the node are the ones the MCP proxies use for a message they cannot read.
//
// Under fail_closed the answer is the hook's fail-safe BLOCK (failSafeVerdict
// in internal/cli/fail_safe.go), in the shape and with the status of any other
// verdict, so every client stops the call, those released before this too
// (ADR-073). Like the hook's, it blocks in audit-only mode and names no
// taxonomy node, because nothing was matched.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, req evaluateRequest, reason error) {
	unevaluated := evaluateResponse{
		Decision: string(policy.DecisionAudit),
		Rules:    []string{"mcp-extract-fail-open"},
		Taxonomy: []string{"unauthorized-execution/agentic-attacks/security-mediator-parse-fail-open"},
		Reasons:  []string{"shield-server refused this request and did not evaluate the call; a client that fails open lets it run: " + reason.Error()},
		Mode:     s.mode,
	}
	if !s.failClosed {
		s.logAudit(req, unevaluated)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": reason.Error()})
		return
	}
	verdict := evaluateResponse{
		Decision:  string(policy.DecisionBlock),
		Rules:     []string{enterprise.FailClosedRuleID},
		Reasons:   []string{"AgentShield: reading the request failed — blocking (fail_closed enabled): " + reason.Error()},
		Mode:      "managed",
		Degraded:  s.degraded,
		SessionID: req.SessionID,
	}
	// Read the rest of a body over the limit and throw it away: a client that
	// is still sending gets a broken connection instead of the answer, and lets
	// the call run. When the request never arrived whole, its client is most
	// likely gone, so the record does not claim a stop.
	record := verdict
	if _, err := io.Copy(io.Discard, r.Body); err != nil || errors.Is(reason, errUnfinishedRequest) {
		record = unevaluated
	}
	s.logAudit(req, record)
	writeJSON(w, http.StatusOK, verdict)
}

// evaluateShell mirrors the IDE hook's evaluation path (see the lock-step
// note in internal/cli/check.go): NormalizeCommand tokenizes for the
// path-extraction state machine but parses the AST from the original string
// (#2831), and the parsed AST feeds the structural + downstream analyzers.
// It is today's path for a command (a request with no route key) and the
// POSIX lane of a routed one (ADR-001 step 2).
func (s *Server) evaluateShell(req evaluateRequest) evaluateResponse {
	result := s.readShell(req.Command, req.Cwd)
	return shellResponse(result, req.Command)
}

// readShell is the POSIX reading of a command: the bash normalizer and the
// analyzer pipeline. shield-server runs no enterprise middleware: the host
// whose managed state that would read is the client's, not this one.
//
// A command past the chain bound, or a text a reading derived from it, is not
// parsed (#4778): walking the parser's tree for it overflows the Go stack,
// which would kill the server and every request in flight. Its reading is a
// lane failure's AUDIT with a chain_too_long note (pastChainBound), under
// fail_closed too: that stops only a request the server refuses (refuse).
// Every shell reading here goes through this one function: a request with no
// route key, the POSIX lane of a routed one, and the PowerShell lane's nested
// bash texts and native-command bridge.
func (s *Server) readShell(command, cwd string) policy.EvalResult {
	return readShellOn(s.engine, command, cwd)
}

// readShellOn is readShell on a given engine: the PowerShell lane reads its
// bridges' texts on one without the is_self_mgmt label (#5640).
func readShellOn(engine *policy.Engine, command, cwd string) policy.EvalResult {
	var result policy.EvalResult
	if chain := shellparse.GuardChainBound(command, func() {
		normalized := normalize.NormalizeCommand(command, cwd)
		result = engine.EvaluateWithParsedCwd(command, normalized.Paths, normalized.Parsed, cwd)
	}); chain != nil {
		if chain.Nesting != "" {
			return engine.EvaluatePastNesting(command, chain)
		}
		return pastChainBound(chain)
	}
	return result
}

// shellResponse is the verdict of a shell-shaped reading, the POSIX lane's or
// the PowerShell lane's: the hook writes both the same way.
func shellResponse(result policy.EvalResult, command string) evaluateResponse {
	return evaluateResponse{
		Decision:         string(result.Decision),
		Rules:            result.TriggeredRules,
		Reasons:          result.Reasons,
		Taxonomy:         result.TaxonomyRefs,
		Explanation:      result.Explanation,
		Notes:            result.Notes,
		OriginalDecision: string(result.OriginalDecision),
		Remediation:      remediation.SuggestForShellRecord(result.TriggeredRules, result.Reasons, command, enterprise.ManagedHost()),
	}
}

// evaluateMCP is today's path for a tool call (a request with no route key)
// and the Structured lane of a routed one (ADR-001 step 2).
func (s *Server) evaluateMCP(req evaluateRequest) evaluateResponse {
	return mcpResponse(s.readMCP(req))
}

func (s *Server) readMCP(req evaluateRequest) mcp.MCPEvalResult {
	args := req.Arguments
	if args == nil {
		args = map[string]interface{}{}
	}

	// Per-session call history feeds sequence rules. The in-process MCP proxy
	// shares one history across all clients (documented caveat in
	// call_history.go); keying by the caller-supplied session_id here is
	// strictly better. No session_id → no history, honestly, rather than a
	// synthesized one correlating unrelated calls.
	//
	// The call is recorded first and evaluated with a history that ends in
	// it, as the MCP proxy does (internal/mcp/handler.go): the matcher reads
	// the last element as the triggering call. Evaluating with the earlier
	// calls only decided every sequence rule one call late, on the next,
	// unrelated call (#5011). RecordAndHistory records and copies under one
	// lock, so a concurrent request on the same session cannot become this
	// call's last element.
	var history []mcp.RecordedCall
	if req.SessionID != "" {
		history = s.sessions.get(req.SessionID).RecordAndHistory(req.ToolName, args)
	}

	// #4653: the protected-path check resolves file-path arguments against
	// the request's cwd, as the shell path resolves a command's. A request
	// without one (or with a relative one) gets no working directory.
	ev := s.mcpEval.InWorkingDir(req.Cwd)
	result := ev.EvaluateToolCallWithHistory(req.ToolName, args, req.ToolDescription, history)

	// #4351, in lock-step with the hook: Claude Code names an MCP server's
	// tool mcp__<server>__<tool>, and pack rules are authored against the bare
	// <tool>. The enterprise gateway sends the wire name here, so evaluate the
	// bare name too and keep it only when it blocks or would block.
	//
	// Both readings get the same history: the calls as recorded, under the
	// wire name, ending in this one. A sequence rule's steps read the session
	// as written, as on the proxies (which have no bare reading), so one
	// written against bare names does not match namespaced calls, this one
	// included. A bare-named last entry alone would be worse: a
	// negative-lookback rule (action_step) would see the bare action but not
	// the namespaced precheck right before it, and record the precheck as
	// missing (#5011).
	if bare, ok := mcp.BareToolName(req.ToolName); ok {
		result = mcp.PreferBlockingBareResult(result,
			ev.EvaluateToolCallWithHistory(bare, args, req.ToolDescription, history))
	}

	// value_limits rules are a separate numeric-threshold pass merged after
	// the rule matcher, gated on not-already-BLOCKed. ApplyValueLimits is the
	// one definition mcp-eval and the proxies share, so this surface cannot
	// mis-simulate a value_limits rule again (#3169) or drop its taxonomy.
	result, _ = s.mcpEval.ApplyValueLimits(result, req.ToolName, args)

	// The verdict above is enforce mode's, from every block source. Apply the
	// mode once, last, so an audit-only BLOCK is recorded as AUDIT with its
	// original decision whichever source decided it (#4356), except a
	// self-protection BLOCK, which blocks in either mode, as on the proxies
	// (#4337 review B1).
	return s.mcpEval.ApplyModeKeepingSelfProtection(result, s.mode, req.ToolName, args)
}

func mcpResponse(result mcp.MCPEvalResult) evaluateResponse {
	return evaluateResponse{
		Decision:         string(result.Decision),
		Rules:            result.TriggeredRules,
		Reasons:          result.Reasons,
		Taxonomy:         result.AllTaxonomyRefs(), // both Go-intercept and YAML-rule refs (#3111)
		OriginalDecision: string(result.OriginalDecision),
		Remediation:      remediation.SuggestForMCPRecord(result.TriggeredRules, result.Reasons, enterprise.ManagedHost()),
	}
}

func (s *Server) logAudit(req evaluateRequest, resp evaluateResponse) {
	if s.audit == nil {
		return
	}
	source := req.Source
	if source == "" {
		source = "shield-server"
	}
	_ = s.audit.Log(logger.AuditEvent{
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
		Command:          req.Command,
		Cwd:              req.Cwd,
		Decision:         resp.Decision,
		Flagged:          len(resp.Rules) > 0,
		TriggeredRules:   resp.Rules,
		Reasons:          resp.Reasons,
		TaxonomyRefs:     resp.Taxonomy,
		Notes:            auditNotes(resp.Notes),
		Mode:             resp.Mode,
		OriginalDecision: resp.OriginalDecision,
		Source:           source,
		SessionID:        req.SessionID,
		Principal:        req.Principal,
		AgentID:          req.AgentID,
		RequestID:        req.RequestID,
		ToolCallID:       req.ToolCallID,
		Identity:         req.Identity,
		ToolName:         req.ToolName,
		MCPArguments:     req.Arguments,
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		// Nothing useful to do: headers are gone. Encoding of our own structs
		// cannot fail; this guards broken client connections only.
		_ = err
	}
}
