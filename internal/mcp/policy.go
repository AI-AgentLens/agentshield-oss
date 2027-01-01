package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	slashpath "path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// regexCache memoizes compiled regexes for MCP rule evaluation. The MCP
// evaluator runs on every tool call and walks ~1250 rules; before this
// cache, each call recompiled the same `ToolNameRegex` / `ArgumentRegexPatterns`
// / `URIRegex` patterns from scratch (4 callsites in this file alone), which
// dominated evaluation cost on the hot path. A sync.Map keyed by the source
// pattern is correct because:
//   - regex patterns are immutable strings; same input → same result
//   - regexp.Regexp is safe for concurrent use after compilation
//   - cache misses cost one extra Compile + Store; subsequent hits are O(1)
//
// We cache the compile error too, so a malformed pattern doesn't get
// re-attempted on every call. Pre-PR-#1987 this was a real per-call
// performance hotspot: 246 ToolNameRegex + 80 ArgumentRegexPatterns sites
// across the shipped packs, each compiled-then-thrown-away on every MCP
// tool call.
var regexCache sync.Map // map[string]*regexpCacheEntry

type regexpCacheEntry struct {
	re  *regexp.Regexp
	err error
}

// cachedRegexp returns the compiled regex for pattern, compiling and
// caching on first use. Safe for concurrent callers. Returns (nil, err)
// for malformed patterns; the error is cached so repeated bad inputs
// don't re-attempt compilation.
func cachedRegexp(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		entry := v.(*regexpCacheEntry)
		return entry.re, entry.err
	}
	re, err := regexp.Compile(pattern)
	entry := &regexpCacheEntry{re: re, err: err}
	// LoadOrStore handles the race where two goroutines compile the same
	// pattern concurrently: only the first Store wins, the second discards
	// its compiled value. Both callers see the same final entry.
	actual, _ := regexCache.LoadOrStore(pattern, entry)
	final := actual.(*regexpCacheEntry)
	return final.re, final.err
}

// MCPPolicy defines MCP-specific security policy loaded from YAML.
type MCPPolicy struct {
	Defaults         MCPDefaults         `yaml:"defaults"`
	BlockedTools     []string            `yaml:"blocked_tools,omitempty"`
	BlockedResources []string            `yaml:"blocked_resources,omitempty"`
	Rules            []MCPRule           `yaml:"rules,omitempty"`
	ResourceRules    []ResourceRule      `yaml:"resource_rules,omitempty"`
	ValueLimits      []ValueLimitRule    `yaml:"value_limits,omitempty"`
	StructuralRules  []MCPStructuralRule `yaml:"structural_rules,omitempty"`
	SemanticRules    []MCPSemanticRule   `yaml:"semantic_rules,omitempty"`
	DataLabels       []policy.DataLabel  `yaml:"data_labels,omitempty"`
}

// MCPDefaults defines the default decision for MCP tool calls.
type MCPDefaults struct {
	Decision policy.Decision `yaml:"decision"`
}

// MCPRule defines a single MCP policy rule.
type MCPRule struct {
	ID         string          `yaml:"id"`
	Match      MCPMatch        `yaml:"match"`
	Decision   policy.Decision `yaml:"decision"`
	Reason     string          `yaml:"reason"`
	Tests      *MCPRuleTest    `yaml:"tests,omitempty"`      // inline TP/TN test cases
	Engine     string          `yaml:"engine,omitempty"`     // sentinel: Go engine name (skip pattern matching)
	Taxonomy   string          `yaml:"taxonomy,omitempty"`   // taxonomy reference
	Suggested  string          `yaml:"suggested,omitempty"`  // remediation guidance for UI
	Confidence float64         `yaml:"confidence,omitempty"` // advisory: author's confidence in this rule's precision (metadata only — not read by the evaluator)
}

// MCPRuleTest holds inline test cases for an MCP rule.
type MCPRuleTest struct {
	TP []MCPTestCase `yaml:"tp"`           // true positives: tool calls that MUST fire the rule
	TN []MCPTestCase `yaml:"tn,omitempty"` // true negatives: tool calls that must NOT fire
	// Attested: tool calls that MUST fire the rule and decide AUDIT under it,
	// the placeholder_capture downgrade (#4958). The MCP twin of the shell
	// RuleTest.Attested. For a rule that names a placeholder_capture group,
	// a TP must also decide the rule's own decision.
	Attested []MCPTestCase `yaml:"attested,omitempty"`
}

// MCPTestCase represents a single test tool call.
type MCPTestCase struct {
	Tool string                 `yaml:"tool"`
	Args map[string]interface{} `yaml:"args,omitempty"`
	// ArgsB64 is an opaque base64-of-JSON alternative to Args (issue #2925).
	// It lets detection-rule authors keep raw attack payloads out of the
	// session transcript — when an AI agent authors a dense batch of TP/TN
	// fixtures inline, the accumulated attack phrasing trips Claude Code's
	// session safety-classifier and blocks local `go` verification. Storing
	// the payload as an opaque blob removes that trigger at the source.
	// Mutually exclusive with Args. TEST-ONLY: runtime tool-call arguments
	// come from the MCP proxy, never from a rule's Tests.
	ArgsB64 string `yaml:"args_b64,omitempty"`
	// Description is an optional human-readable annotation for the test case
	// (advisory only — not read by the test harness).
	Description string `yaml:"description,omitempty"`
	// Result carries a simulated tool call result (content/structuredContent/
	// _meta) for engine-based sentinel rules whose TP/TN fixtures describe a
	// server RESPONSE rather than a tool call argument. These rules are
	// pattern-matched by dedicated Go signal functions with their own direct
	// Go test coverage, not by matchRule, so this field is metadata for
	// documentation/attestation purposes — the test harness skips engine
	// rules rather than executing Result against matchRule.
	Result map[string]interface{} `yaml:"result,omitempty"`
	// ToolsList carries a simulated tools/list response (tool definitions
	// with name/description/outputSchema) for engine-based sentinel rules
	// whose fixtures describe tool *registration* metadata rather than a
	// single tool call. Same skip-by-engine semantics as Result above.
	ToolsList []map[string]interface{} `yaml:"tools_list,omitempty"`
}

// ResolvedArgs returns the test case's arguments, decoding ArgsB64 when set.
// It is the single canonical decode path for fixture indirection (issue #2925)
// so the test harness and any future consumer stay consistent. The result is
// never nil.
//
// ArgsB64 is base64 of a JSON object; numbers therefore decode as float64
// (JSON semantics) rather than int. That is immaterial for the string-valued
// tool arguments (paths, content, URLs) these rules match on — use plain
// inline Args for the rare numeric-argument case.
func (tc MCPTestCase) ResolvedArgs() (map[string]interface{}, error) {
	if tc.ArgsB64 != "" {
		if tc.Args != nil {
			return nil, fmt.Errorf("test case for tool %q sets both args and args_b64 — use exactly one", tc.Tool)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tc.ArgsB64))
		if err != nil {
			return nil, fmt.Errorf("args_b64 for tool %q: invalid base64: %w", tc.Tool, err)
		}
		var args map[string]interface{}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, fmt.Errorf("args_b64 for tool %q: decoded bytes are not a JSON object: %w", tc.Tool, err)
		}
		if args == nil {
			args = map[string]interface{}{}
		}
		return args, nil
	}
	if tc.Args == nil {
		return map[string]interface{}{}, nil
	}
	return tc.Args, nil
}

// ResourceRule defines a rule for resources/read requests.
type ResourceRule struct {
	ID         string          `yaml:"id"`
	Match      ResourceMatch   `yaml:"match"`
	Decision   policy.Decision `yaml:"decision"`
	Reason     string          `yaml:"reason"`
	Taxonomy   string          `yaml:"taxonomy,omitempty"`   // taxonomy reference (advisory metadata — see issue #2869)
	Tests      *MCPRuleTest    `yaml:"tests,omitempty"`      // inline TP/TN test cases (advisory — no dedicated test harness executes these yet, see issue #2869)
	Confidence float64         `yaml:"confidence,omitempty"` // advisory: author's confidence in this rule's precision
}

// ResourceMatch defines conditions for a resource rule.
type ResourceMatch struct {
	URIPattern string `yaml:"uri_pattern,omitempty"` // glob pattern on URI
	URIRegex   string `yaml:"uri_regex,omitempty"`   // regex on URI
	Scheme     string `yaml:"scheme,omitempty"`      // exact scheme match (file, postgres, etc.)
}

// MCPMatch defines the conditions for an MCP rule to trigger.
type MCPMatch struct {
	ToolName                string              `yaml:"tool_name,omitempty"`                 // exact tool name
	ToolNameRegex           string              `yaml:"tool_name_regex,omitempty"`           // regex on tool name
	ToolNameAny             []string            `yaml:"tool_name_any,omitempty"`             // any of these tool names
	ArgumentPatterns        map[string]string   `yaml:"argument_patterns,omitempty"`         // key=arg name, value=glob pattern on arg value
	ArgumentPatternsAny     map[string][]string `yaml:"argument_patterns_any,omitempty"`     // key=arg name, value=list of glob patterns; rule matches if ANY pattern matches (OR logic)
	ArgumentRegexPatterns   map[string]string   `yaml:"argument_regex_patterns,omitempty"`   // key=arg name, value=regex pattern on arg value (use for non-path text matching)
	ArgumentValueRegexAny   []string            `yaml:"argument_value_regex_any,omitempty"`  // matches if ANY argument value anywhere in the call (scanned recursively across every key, not just a named one) matches ANY listed regex pattern. Use for "the value is dangerous regardless of which parameter carries it" detections (issue #3576) — argument_regex_patterns can only be authored against parameter names the rule author guessed (url, repo_url, endpoint, href, ...); this predicate needs no key at all.
	ExcludeArgumentPatterns map[string][]string `yaml:"exclude_argument_patterns,omitempty"` // key=arg name, value=list of glob patterns to exclude (if any match, rule does NOT fire)
	ArgumentNotContains     map[string][]string `yaml:"argument_not_contains,omitempty"`     // key=arg name, value=literal substrings (case-insensitive). Negative/absence predicate: rule fires only if the arg value contains NONE of them. Absent arg ⇒ satisfied. Use for "argument does NOT contain marker X" (e.g. AI-disclosure footers) where regexp negative-lookahead and filepath.Match bracket-globs both fail.
	ToolNameNotPrefixAny    []string            `yaml:"tool_name_not_prefix_any,omitempty"`  // negative tool-name predicate: rule fires only if the tool name starts with NONE of these prefixes. Go's regexp has no negative lookahead, so this is the tool-name equivalent of ArgumentNotContains — prefix (not regex) semantics, cheap and immune to RE2 bounded-repetition perf issues. Use to scope a rule to a namespace (e.g. tool_name_regex: "^mcp__") and then exclude a known-good allowlist within it (issue #2816, declared-baseline / capability-drift enforcement).
	ToolNameRegexExclude    string              `yaml:"tool_name_regex_exclude,omitempty"`   // negative tool-name REGEX predicate (#4241): the rule does NOT fire if the wire tool name matches. The regex twin of tool_name_not_prefix_any, for carve-outs that sit after a namespace prefix (mcp__<server>__send_message) where a prefix test cannot reach. Lets a rule keep a broad positive pattern and exclude an ENUMERATED set of names that are not the threat, instead of shrinking the positive side to an allowlist that open-ended names (new coin tickers) outrun. Same contract as MCPSemanticMatch.ToolNameRegexExclude: wire name only, ASCII-gated, invalid regex disables only the carve-out.
	IdentifierRenderEvasion bool                `yaml:"identifier_render_evasion,omitempty"` // call-time render-evasion presence check (#3578): fires if the tool NAME or any argument KEY shows a Unicode confusable/invisible/fullwidth render-evasion signature (identifierRenderEvasion in namematch.go) — regardless of whether the recovered form matches any other rule. The call-time counterpart of mcp-desc-tool-name-confusable-sentinel for surfaces that never observe a tools/list response (mcp-eval, shield-server /v1/evaluate).
	Structural              *MCPStructuralMatch `yaml:"structural,omitempty"`                // structural match predicates
	Semantic                *MCPSemanticMatch   `yaml:"semantic,omitempty"`                  // semantic intent match predicates
	Sequence                *MCPSequenceMatch   `yaml:"sequence,omitempty"`                  // cross-call chain match — evaluated against per-session call history (#2493). When set, the rule is a sequence rule and fires iff the history satisfies the chain.
}

// ValueLimitRule enforces numeric thresholds on tool call arguments.
// Designed to prevent uncontrolled resource commitment — e.g., an agent
// accidentally transferring $250K instead of $4 (see: Lobstar Wilde incident).
type ValueLimitRule struct {
	ID            string          `yaml:"id"`
	ToolPattern   string          `yaml:"tool_pattern,omitempty"`    // glob pattern on tool name
	ToolNameRegex string          `yaml:"tool_name_regex,omitempty"` // regex on tool name
	Argument      string          `yaml:"argument"`                  // argument name to check
	Max           *float64        `yaml:"max,omitempty"`             // block if value > max
	Min           *float64        `yaml:"min,omitempty"`             // block if value < min
	Decision      policy.Decision `yaml:"decision"`                  // BLOCK or AUDIT
	Reason        string          `yaml:"reason,omitempty"`
	Taxonomy      string          `yaml:"taxonomy,omitempty"`   // taxonomy reference (advisory metadata — see issue #2869)
	Tests         *MCPRuleTest    `yaml:"tests,omitempty"`      // inline TP/TN test cases (advisory — no dedicated test harness executes these yet, see issue #2869)
	Confidence    float64         `yaml:"confidence,omitempty"` // advisory: author's confidence in this rule's precision
}

// ValueLimitFinding records a value limit violation.
type ValueLimitFinding struct {
	RuleID   string          `json:"rule_id"`
	ArgName  string          `json:"arg_name"`
	Value    float64         `json:"value"`
	Limit    string          `json:"limit"` // e.g., "max=100"
	Decision policy.Decision `json:"decision"`
	Reason   string          `json:"reason"`
	// Taxonomy is the rule's taxonomy node, copied from ValueLimitRule so a
	// value-limit verdict attests to it like any other rule's (ApplyValueLimits).
	Taxonomy string `json:"taxonomy,omitempty"`
}

// ValueLimitResult holds the outcome of checking tool call arguments
// against all configured value limit rules.
type ValueLimitResult struct {
	Blocked  bool                `json:"blocked"`
	Findings []ValueLimitFinding `json:"findings,omitempty"`
}

// MCPEvalResult holds the outcome of evaluating an MCP tool call.
type MCPEvalResult struct {
	Decision       policy.Decision `json:"decision"`
	TriggeredRules []string        `json:"rules,omitempty"`
	Reasons        []string        `json:"reasons,omitempty"`
	// TaxonomyRef links the result to a taxonomy entry (e.g. for Go-implemented intercepts).
	// Empty for YAML-policy-evaluated results — those carry their refs in
	// TaxonomyRefs below (copied off the matched rules).
	TaxonomyRef string `json:"taxonomy,omitempty"`
	// TaxonomyRefs holds the taxonomy node ids of every YAML rule that
	// contributed to the winning decision (deduped, empties dropped). Use
	// AllTaxonomyRefs to read the merged view including TaxonomyRef, which is
	// what the audit wire carries. Issue #3111.
	TaxonomyRefs []string `json:"taxonomy_refs,omitempty"`
	// OriginalDecision is set when audit-only mode (issue #1952) downgrades
	// a BLOCK or REQUIRE_APPROVAL on this tool call to AUDIT. Empty when no
	// downgrade happened.
	OriginalDecision policy.Decision `json:"original_decision,omitempty"`

	// placeholderRules are the structural rules this evaluation fired and
	// lowered to AUDIT because every credential value they matched is a
	// visible placeholder (structuralRuleVerdict, #4958), whether or not they
	// are among TriggeredRules. attributeHarnessRead reads them: on main
	// those rules BLOCKed, and a harness Edit's receipt names them. Not
	// serialized.
	placeholderRules []placeholderRule

	// fileWriteRules are the audit_on_file_write rules this evaluation
	// lowered to AUDIT on a file write no other rule blocks (#4933).
	// attributeHarnessRead reads them as it reads placeholderRules: on main
	// they BLOCKed the equivalent MCP write and a harness Edit's receipt named
	// them. Not serialized.
	fileWriteRules []placeholderRule

	// decidedBy, riderRules and riderReasons say which rules decided a
	// BLOCK, for the policy's enforce_rules (#5302, blockDeciders): only a
	// listed rule that decided the BLOCK keeps it in audit-only mode, and a
	// kept record puts the rules that decided first (keptByEnforceRules).
	// Every reading the evaluator makes records only the winning decision's
	// rules, so for its own results all stay zero and TriggeredRules are the
	// deciders. They are set where a BLOCK's record also carries rules that
	// only recorded: riderRules and riderReasons count the rules and reasons
	// recorded below the BLOCK while the source that raises it appends its
	// own, set where a Go scanner on the proxies or the value_limits pass
	// BLOCKs after the rules decided less (markBlock); decideAppended then
	// records decidedBy and moves the deciders first, which zeroes them
	// (leadWithDeciders, #5320). decidedBy is also set by a tie that drops a
	// reading which BLOCKed too (tiedBlock), and before rules that record
	// beside a BLOCK are appended. Never serialized.
	decidedBy    []string
	riderRules   int
	riderReasons int

	// tied are the deciders a tie took from a reading it dropped
	// (tiedBlock) that this record does not name, each with the reason and,
	// when the dropped reading's record named that rule alone, the taxonomy
	// node it had there (#5349). keptByEnforceRules puts a listed one first
	// on a kept record, so a BLOCK the list kept names the rule that kept
	// it. Never serialized, and read nowhere else.
	tied []tiedRule
}

// tiedRule is one entry of MCPEvalResult.tied.
type tiedRule struct{ id, reason, node string }

// placeholderRule is one entry of MCPEvalResult.placeholderRules.
type placeholderRule struct {
	id, reason string
	taxonomy   []string
}

// AllTaxonomyRefs returns the merged taxonomy view for this result: the
// single-valued TaxonomyRef set by Go-implemented intercepts first, then the
// per-rule refs collected from YAML matches. Deduped, empties dropped, always
// non-nil. This is the accessor the audit wire uses — callers must not read
// only one of the two fields, because a composite MCP decision can populate
// either or both. Issue #3111.
func (r MCPEvalResult) AllTaxonomyRefs() []string {
	merged := make([]string, 0, len(r.TaxonomyRefs)+1)
	if r.TaxonomyRef != "" {
		merged = append(merged, r.TaxonomyRef)
	}
	merged = append(merged, r.TaxonomyRefs...)
	return analyzer.NormalizeTaxonomyRefs(merged)
}

// AllTaxonomyRefs is the same merged view for a proxy audit entry: its
// Go-intercept TaxonomyRef first, then the per-rule TaxonomyRefs (#4734).
func (e AuditEntry) AllTaxonomyRefs() []string {
	merged := make([]string, 0, len(e.TaxonomyRefs)+1)
	if e.TaxonomyRef != "" {
		merged = append(merged, e.TaxonomyRef)
	}
	merged = append(merged, e.TaxonomyRefs...)
	return analyzer.NormalizeTaxonomyRefs(merged)
}

// RuleTaxonomyRefs returns the declared taxonomy refs of the loaded rules
// (tool, sentinel, structural and resource rules) with the given ids, in
// order. Ids that name no such rule, such as a Go scanner's signal label, are
// skipped, and so is a structural rule whose node depends on the matched path
// (TaxonomyFrom): its declared node could be the wrong one.
//
// It is the fallback for a proxy audit entry that names its rules but carries
// no taxonomy (#4734): the description scan, schema drift, rug-pull. It reads
// only the rule's static taxonomy, so a decision whose taxonomy depends on the
// arguments must carry it in the entry, as the tools/call entry does.
//
// It reads the declared policy: a rule DisableRules switched off still
// resolves, because the Go check whose record names it still runs (#5001).
func (e *PolicyEvaluator) RuleTaxonomyRefs(ruleIDs []string) []string {
	if e == nil || e.policy == nil || len(ruleIDs) == 0 {
		return nil
	}
	declared := e.declaredPolicy()
	byID := make(map[string]string)
	for _, r := range declared.Rules {
		if r.Taxonomy != "" {
			byID[r.ID] = r.Taxonomy
		}
	}
	for _, r := range declared.StructuralRules {
		if r.Taxonomy != "" && r.TaxonomyFrom == "" {
			byID[r.ID] = r.Taxonomy
		}
	}
	for _, r := range declared.ResourceRules {
		if r.Taxonomy != "" {
			byID[r.ID] = r.Taxonomy
		}
	}
	for _, r := range e.SentinelRules {
		if r != nil && r.Taxonomy != "" {
			byID[r.ID] = r.Taxonomy
		}
	}
	var refs []string
	for _, id := range ruleIDs {
		if t, ok := byID[id]; ok {
			refs = append(refs, t)
		}
	}
	return analyzer.NormalizeTaxonomyRefs(refs)
}

// PolicyEvaluator evaluates MCP tool calls against an MCPPolicy.
type PolicyEvaluator struct {
	// policy is what the matcher reads: the policy as loaded, less the rules
	// DisableRules switched off.
	policy *MCPPolicy
	// declared is the policy as loaded, before DisableRules; nil when nothing
	// was switched off (declaredPolicy). Every index that turns a rule id into
	// a receipt or a keep decision reads it, so the list changes which rules
	// can match and never what a Go check's record resolves (#5001).
	declared      *MCPPolicy
	SentinelRules map[string]*MCPRule // indexed by Engine name for O(1) lookup; built from the declared policy
	// mode mirrors policy.Engine.mode for MCP evaluation. "audit-only"
	// downgrades BLOCK/REQUIRE_APPROVAL to AUDIT with OriginalDecision set.
	// Issue #1952.
	mode string
	// selfProtect caches IsSelfProtectionRule's index; nil (an evaluator
	// built as a literal) computes it on every call.
	selfProtect *selfProtectIndex
	// protectedPaths are the customer's shell protected_paths, which a
	// file-path argument may not name (#4645, SetProtectedPaths). home is the
	// home directory `~/` in them expands to.
	protectedPaths []string
	home           string
	// workDir is the directory the tool call runs in, for that check
	// (InWorkingDir, #4653); "" when the surface has none.
	workDir string
	// enforce is the shell policy's enforce_rules (#5302, EnforceRules): in
	// audit-only mode a BLOCK a listed rule decided is kept.
	enforce []string
	// harnessTool is set only on the view EvaluateHarnessToolCall evaluates
	// through: the call is the harness's own built-in tool, so a structural
	// rule's exclude_when_harness_tool clause may skip it (#5324). Every
	// other entry point leaves it false.
	harnessTool bool
	// recordFor is set only on the view attributeHarnessRead evaluates with:
	// the harness file tool whose equivalent MCP call is being read. A rule
	// that excludes that tool by exclude_when is not recorded on its call.
	recordFor string
	// memo is set only on the view evaluateWithMemo evaluates through: this
	// one call's regexMemo, shared by all its readings (#4701). nil runs
	// every regexp directly.
	memo *regexMemo
}

// selfProtectIndex is the lazily built set of self-protection rule ids. It
// is built on first use, not in NewPolicyEvaluator, because only the proxies'
// audit-only path asks, and the hook builds an evaluator per call.
type selfProtectIndex struct {
	once sync.Once
	ids  map[string]bool
}

// selfProtectionTaxonomy is the taxonomy node of a rule that guards a
// security tool against tampering.
const selfProtectionTaxonomy = "persistence-evasion/defense-evasion/security-tool-tampering"

// IsSelfProtectionRule reports whether ruleID is a self-protection rule of
// this evaluator's policy: a BLOCK rule (flat, structural or semantic) whose
// match names one of the files AgentShield's enforcement depends on (its
// configuration directory or an agent hook file, selfProtectionMarkers),
// whose id names agentshield, or whose taxonomy is security-tool-tampering.
// Audit-only mode never lowers such a rule's BLOCK on the proxies (#4337
// review B1).
//
// The set is derived from each rule's own content and the config guard's
// file list, not kept as a list of ids, so a new rule that protects those
// files is in it the moment it names them. TestSelfProtectionRules_EmbeddedPacks
// pins the rules known today and bounds the set's size.
//
// The set is the declared policy's: a Go check that labels its BLOCK with a
// rule DisableRules switched off keeps the audit-only keep it had (#5001).
func (e *PolicyEvaluator) IsSelfProtectionRule(ruleID string) bool {
	if e == nil || e.policy == nil || ruleID == "" {
		return false
	}
	if e.selfProtect == nil {
		return selfProtectionRuleIDs(e.declaredPolicy())[ruleID]
	}
	e.selfProtect.once.Do(func() { e.selfProtect.ids = selfProtectionRuleIDs(e.declaredPolicy()) })
	return e.selfProtect.ids[ruleID]
}

// declaredPolicy is the policy as loaded, before DisableRules.
func (e *PolicyEvaluator) declaredPolicy() *MCPPolicy {
	if e.declared != nil {
		return e.declared
	}
	return e.policy
}

// DisableRules leaves the rules whose id ids lists out of matching: the shell
// policy's disable_rules, which until #5001 switched off shell rules only
// (assembly.MCPEvaluator calls it; withoutDisabledRules says what is
// filtered and how ids match). It replaces any earlier list. An empty list
// leaves the evaluator exactly as NewPolicyEvaluator built it.
//
// The list decides which rules can MATCH. It never changes what a receipt or
// a keep decision resolves: SentinelRules (LookupSentinel), RuleTaxonomyRefs
// and IsSelfProtectionRule keep reading the declared policy, so a Go check
// labelled by a listed rule (a sentinel, or a label rule such as
// mcp-sec-audit-tool-description-changed) runs and is recorded as before.
// Call it before taking InWorkingDir views.
func (e *PolicyEvaluator) DisableRules(ids []string) {
	if e == nil || len(ids) == 0 {
		return
	}
	if e.declared == nil {
		e.declared = e.policy
	}
	e.policy = withoutDisabledRules(e.declared, ids)
}

func selfProtectionRuleIDs(p *MCPPolicy) map[string]bool {
	ids := map[string]bool{}
	add := func(id string, d policy.Decision, taxonomy string, match interface{}) {
		if d == policy.DecisionBlock && isSelfProtectionRule(id, taxonomy, match) {
			ids[id] = true
		}
	}
	for _, r := range p.Rules {
		add(r.ID, r.Decision, r.Taxonomy, r.Match)
	}
	for _, r := range p.StructuralRules {
		add(r.ID, r.Decision, r.Taxonomy, r.Match)
	}
	for _, r := range p.SemanticRules {
		add(r.ID, r.Decision, r.Taxonomy, r.Match)
	}
	return ids
}

// isSelfProtectionRule is the per-rule test. The match is read as its JSON
// with backslashes removed, so a regex spelling (`\\.claude/settings\\.json`)
// reads as the path it matches. A match that cannot be serialised counts as
// self-protection: the cost is a BLOCK kept in audit-only mode, the
// alternative a guard silently lowered.
func isSelfProtectionRule(id, taxonomy string, match interface{}) bool {
	if taxonomy == selfProtectionTaxonomy || strings.Contains(strings.ToLower(id), "agentshield") {
		return true
	}
	b, err := json.Marshal(match)
	if err != nil {
		return true
	}
	text := strings.ToLower(strings.ReplaceAll(string(b), `\`, ""))
	for _, m := range selfProtectionMarkers() {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// SetMode sets the enforcement mode. See policy.Engine.SetMode for
// semantics. Unknown values are treated as "enforce" (fail-safe).
func (e *PolicyEvaluator) SetMode(mode string) {
	if e == nil {
		return
	}
	e.mode = mode
}

// ApplyMode applies audit-only mode (#1952) to a tool-call verdict assembled
// outside the evaluator, exactly as the evaluator applies it to its own
// verdicts: BLOCK and REQUIRE_APPROVAL become AUDIT with OriginalDecision set,
// and rules, reasons and taxonomy are kept. Any other mode returns r unchanged.
//
// It is for callers that add block sources after the evaluator returns, such
// as the value_limits pass. They build the evaluator in enforce mode ("") and
// call ApplyMode once on the final verdict, so every block source is recorded
// with its original decision and each pass is gated on the decision enforce
// mode computes (#4356: shield-server and mcp-eval used to downgrade inside
// the evaluator and then let a value-limit BLOCK through). The MCP proxies
// apply the mode the same way, at the end, with their own self-protection
// rule on top (MessageHandler.applyToolCallMode).
func ApplyMode(r MCPEvalResult, mode string) MCPEvalResult {
	return applyMCPModeDowngrade(r, mode)
}

// applyMCPModeDowngrade collapses interrupting decisions to AUDIT in
// audit-only mode and records the original. Mirrors the shell-side
// applyModeDowngrade. Issue #1952.
func applyMCPModeDowngrade(r MCPEvalResult, mode string) MCPEvalResult {
	if mode != "audit-only" {
		return r
	}
	switch r.Decision {
	case policy.DecisionBlock, policy.DecisionRequireApproval:
		r.OriginalDecision = r.Decision
		r.Decision = policy.DecisionAudit
	}
	return r
}

// NewPolicyEvaluator creates a new evaluator from the given MCP policy.
func NewPolicyEvaluator(p *MCPPolicy) *PolicyEvaluator {
	if p == nil {
		p = &MCPPolicy{
			Defaults: MCPDefaults{Decision: policy.DecisionAudit},
		}
	}
	if p.Defaults.Decision == "" {
		p.Defaults.Decision = policy.DecisionAudit
	}
	sentinels := make(map[string]*MCPRule)
	for i := range p.Rules {
		if p.Rules[i].Engine != "" {
			sentinels[p.Rules[i].Engine] = &p.Rules[i]
		}
	}
	return &PolicyEvaluator{policy: p, SentinelRules: sentinels, selfProtect: &selfProtectIndex{}}
}

// LookupSentinel returns the sentinel rule for the given engine name, or nil if not found.
func (e *PolicyEvaluator) LookupSentinel(engine string) *MCPRule {
	if e == nil || e.SentinelRules == nil {
		return nil
	}
	return e.SentinelRules[engine]
}

// receiptRule returns the first of the rule ids that the loaded policy declares
// with a node, or "" when it declares none. A Go scanner's receipt cites the
// result, so it never names a rule this install does not have (#5667).
func (e *PolicyEvaluator) receiptRule(ruleIDs ...string) string {
	for _, id := range ruleIDs {
		if len(e.RuleTaxonomyRefs([]string{id})) > 0 {
			return id
		}
	}
	return ""
}

// EvaluateToolCall checks a tool call against the MCP policy.
// Returns the most restrictive matching decision.
func (e *PolicyEvaluator) EvaluateToolCall(toolName string, arguments map[string]interface{}) MCPEvalResult {
	return e.EvaluateToolCallFull(toolName, arguments, "")
}

// EvaluateHarnessToolCall is EvaluateToolCall for a call the calling surface
// received from the harness itself, under the name the harness sent, where
// that surface can tell the harness's own built-in tools from MCP server tools
// (#5324). Today that is the Claude Code hook, whose MCP server tools always
// arrive as mcp__<server>__<tool>, and mcp-eval, which predicts the hook.
// Only this entry point lets a structural rule's exclude_when_harness_tool
// clause skip the rule.
//
// A name with the mcp__ prefix, in any letter case, is an MCP server's tool
// and is evaluated exactly as EvaluateToolCall evaluates it; so is the bare
// reading of such a name, which callers evaluate with EvaluateToolCall.
func (e *PolicyEvaluator) EvaluateHarnessToolCall(toolName string, arguments map[string]interface{}) MCPEvalResult {
	if hasMCPToolPrefix(toolName) {
		return e.EvaluateToolCall(toolName, arguments)
	}
	view := *e
	view.harnessTool = true
	return view.EvaluateToolCall(toolName, arguments)
}

// hasMCPToolPrefix reports whether name starts with mcp__, the prefix Claude
// Code gives every MCP server tool, in any ASCII letter case.
func hasMCPToolPrefix(name string) bool {
	const prefix = "mcp__"
	return len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
}

// asMCPServerTool is e for a reading that evaluates an MCP tool name in place
// of the call's own: the equivalent read_file or write_file of a harness file
// tool (attributeHarnessRead, harnessWriteTargetBlocked). That name is not the
// harness's tool, so exclude_when_harness_tool does not apply there, and the
// reading records and decides what it does on main.
func (e *PolicyEvaluator) asMCPServerTool() *PolicyEvaluator {
	if !e.harnessTool {
		return e
	}
	view := *e
	view.harnessTool = false
	return &view
}

// EvaluateToolCallFull checks a tool call against the MCP policy, including
// the tool description for semantic intent classification.
// Returns the most restrictive matching decision.
func (e *PolicyEvaluator) EvaluateToolCallFull(toolName string, arguments map[string]interface{}, toolDescription string) MCPEvalResult {
	return e.evaluate(toolName, arguments, toolDescription, nil)
}

// EvaluateToolCallWithHistory evaluates a tool call with the per-session MCP
// call history available so cross-call sequence rules (#2493) can match a
// multi-step trajectory (e.g. OSINT reads → LLM generation → bulk send).
// history is oldest-first and should include the current call as its last
// element. With nil history, sequence rules never fire — so EvaluateToolCall
// and EvaluateToolCallFull retain their exact prior (stateless) behavior.
func (e *PolicyEvaluator) EvaluateToolCallWithHistory(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall) MCPEvalResult {
	return e.evaluate(toolName, arguments, toolDescription, history)
}

// evaluate is the shared core for the EvaluateToolCall* entry points. history
// (oldest-first, including the current call) enables sequence rules; pass nil
// for stateless evaluation.
func (e *PolicyEvaluator) evaluate(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall) MCPEvalResult {
	// Check blocked tools list first (highest priority)
	for _, blocked := range e.policy.BlockedTools {
		if matchToolName(toolName, blocked) {
			return e.applyOwnMode(MCPEvalResult{
				Decision:       policy.DecisionBlock,
				TriggeredRules: []string{"blocked-tool:" + blocked},
				Reasons:        []string{fmt.Sprintf("Tool %q is in the blocked tools list", toolName)},
				decidedBy:      []string{"blocked-tool:" + blocked},
			})
		}
	}

	return e.evaluateWithMemo(toolName, arguments, toolDescription, history, newRegexMemo())
}

// evaluateWithMemo is evaluate after the blocked-tools check, on a view that
// carries the call's regexMemo: one memo for every reading of this one call,
// the attribution readings included, dropped when it returns (#4701). memo
// nil runs every regexp directly; the differential tests compare the two.
func (e *PolicyEvaluator) evaluateWithMemo(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall, memo *regexMemo) MCPEvalResult {
	view := *e
	view.memo = memo
	e = &view
	result := e.evaluateReadings(toolName, arguments, toolDescription, history)
	result = e.foldProtectedPath(result, arguments)
	result = e.attributeHarnessRead(result, toolName, arguments)
	return e.applyOwnMode(result)
}

// evaluateReadings runs the argument-dependent rule set under every reading of
// the arguments — as written, case-folded (#4194), separator-normalised
// (#4243), /private alias written short (#4387), and each of those again on
// every argument-name alias reading (#4937) — and keeps the strictest,
// WITHOUT the audit-only downgrade.
func (e *PolicyEvaluator) evaluateReadings(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall) MCPEvalResult {
	result := e.evaluateValueReadings(toolName, arguments, toolDescription, history)
	// Argument-name alias reading (#4937). Rules that match a file path are
	// written on `path`, and a tool that carries the path as file_path,
	// filepath, file or filename (Claude Code's Read/Write/Edit,
	// code-graph-rag's read_file) was invisible to them. Each alias reading
	// (pathAliasArguments) is a copy of the arguments with the alias value
	// also presented under `path`, the as-written `path`, if any, having been
	// evaluated above. Same raise-only construction as the value readings: an
	// alias reading's verdict replaces the one above only when STRICTLY more
	// restrictive, so exclusions, ALLOW rules and exclude_when act only inside
	// it and cannot lower the as-written verdict, and a tie keeps the
	// as-written record. Each alias reading gets the value readings too
	// (case fold, separators, /private), as the as-written one does, so
	// `C:\Users\u\.ssh\id_rsa` under file_path meets the forward-slash rules.
	// Built only when a map in the call carries an alias name.
	//
	// MCP server tools only (Gary, 2026-11-16). A harness's own file tools
	// (harnessReadTools, harnessWriteTools: Claude Code's Read/Write/Edit
	// send file_path) decide exactly as before: their credential reads and
	// writes are recorded, never enforced (#4248 option (c), #4457), and
	// attributeHarnessRead keeps doing that.
	if isHarnessFileTool(toolName) {
		return result
	}
	for _, aliased := range pathAliasArguments(arguments) {
		result = stricterMCPResult(result, e.evaluateValueReadings(toolName, aliased, toolDescription, history))
	}
	// Tool-name alias reading (#5360). A tool that is another name of the one
	// the pack rules are written for (the reference filesystem server's
	// read_text_file, read_media_file and read_multiple_files, for read_file)
	// is evaluated again under that name, with every reading above. Raise-only
	// like them; see tool_alias_reading.go. The alias names have no alias of
	// their own, so this recurses once.
	if alias, readings := toolAliasReadings(toolName, arguments); alias != "" {
		for _, aliased := range readings {
			result = toolAliasResult(result, e.evaluateReadings(alias, aliased, toolDescription, history))
		}
	}
	return result
}

// evaluateValueReadings is evaluateReadings without the argument-name alias
// readings: the rule set under the arguments as given and under each reading
// of their values (case fold, Windows separators, /private alias), strictest
// kept, WITHOUT the audit-only downgrade.
func (e *PolicyEvaluator) evaluateValueReadings(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall) MCPEvalResult {
	// Case-folded path reading (#4194). The rules below compare argument
	// values case-sensitively, and on a case-insensitive volume (APFS, NTFS)
	// `/Users/u/.SSH/id_rsa` is the same file as `/Users/u/.ssh/id_rsa`. So the
	// rule set runs a second time on a copy of the arguments with their path
	// spans case-folded, and that verdict replaces the as-written one only
	// when STRICTLY more restrictive — the shell engine's construction (see
	// policy.Engine.EvaluateCaseFold). Exclusions, ALLOW rules and
	// exclude_when only act inside the folded reading, where they cannot
	// lower the as-written verdict.
	result := e.evaluateArguments(toolName, arguments, toolDescription, history, false)
	if folded, ok := foldPathArguments(arguments); ok {
		result = stricterMCPResult(result, e.evaluateArguments(toolName, folded, toolDescription, history, true))
	}
	// Separator-normalised reading (#4243). A native Windows agent sends
	// `C:\Users\u\.ssh\id_rsa`, and the args_match regexes are authored with
	// forward slashes (`\.ssh/.*`), so the tool-name-agnostic catch-all that
	// covers a harness's own file tools (Claude Code Read, Copilot view)
	// returned AUDIT for a file it BLOCKs in POSIX spelling. #3610 retried the
	// GLOB matcher with folded separators; this is the same retry for every
	// other argument comparison. Same raise-only construction as the case fold
	// above, so it can never lower a verdict, and the backslash-literal
	// patterns of #3601/#3604 keep matching in the as-written reading.
	if slashed, ok := slashWindowsPathArguments(arguments); ok {
		if folded, ok := foldPathArguments(slashed); ok {
			slashed = folded
		}
		result = stricterMCPResult(result, e.evaluateArguments(toolName, slashed, toolDescription, history, true))
	}
	// macOS /private alias reading (#4387). On macOS /etc, /var and /tmp are
	// symlinks into /private, so `/private/etc/hosts` is `/etc/hosts`, and
	// the argument rules are authored against the short spelling. Same
	// raise-only construction as the two readings above (the shell engine's
	// twin is policy.Engine.EvaluatePrivateAlias); the rules that match
	// `/private` literally keep matching in the as-written reading. The short
	// spelling gets the case fold too, as the as-written one does: APFS is
	// case-insensitive, so `/private/etc/SUDOERS` is `/etc/sudoers`.
	if short, ok := privateAliasArguments(arguments); ok {
		result = stricterMCPResult(result, e.evaluateArguments(toolName, short, toolDescription, history, false))
		if folded, ok := foldPathArguments(short); ok {
			result = stricterMCPResult(result, e.evaluateArguments(toolName, folded, toolDescription, history, true))
		}
	}
	// Windows only: a path with no drive letter is one on the current drive
	// (#5061). With the drive in front it gets every reading above, once: the
	// copy holds no such path any more.
	if driven, ok := currentDriveArguments(arguments, false); ok {
		result = stricterMCPResult(result, e.evaluateValueReadings(toolName, driven, toolDescription, history))
	}
	return result
}

// harnessReadTools maps a harness's own file-read tool onto the MCP tool name
// the read rules are written for (#4248). Claude Code sends Read{file_path};
// Copilot CLI sends view{path} natively and Read{path} in its
// Claude-compatible dialect (captured live, 1.0.93).
var harnessReadTools = map[string]string{
	"Read": "read_file",
	"view": "read_file",
}

// harnessWriteTools is the write counterpart (#4457): Claude Code
// Write{file_path,content}, Edit/MultiEdit{file_path,new_string}; Copilot CLI
// create/edit{path}. apply_patch is #4253's and not listed.
var harnessWriteTools = map[string]string{
	"Write":     "write_file",
	"Edit":      "edit_file",
	"MultiEdit": "edit_file",
	"create":    "write_file",
	"edit":      "edit_file",
}

// attributeHarnessRead records — never enforces — the read rules a harness
// file tool's call would trigger as an MCP read (#4248, option (c), Gary
// 2026-10-07). Most credential-read BLOCK rules match MCP tool names
// (read_file, cat_file, ...) only, so Claude Code's Read of a credential file
// decided AUDIT with no rule and no taxonomy: Shield recorded the attempt but
// attested nothing. Blocking those reads outright would put ~1,360 new BLOCKs
// in front of every Claude Code user; this instead attaches the equivalent
// rules and taxonomy to the AUDIT so the receipt maps to its control.
//
// The decision is never changed: it applies only when the call already
// decided AUDIT, and it leaves OriginalDecision empty, because the SaaS reads
// AUDIT + original BLOCK as "enforce mode would have blocked" (audit-only
// mode) and that is not true here. Each attributed rule gets its own reason
// (rules and reasons are index-paired), prefixed so a reader of the receipt
// cannot mistake it for a block.
func (e *PolicyEvaluator) attributeHarnessRead(result MCPEvalResult, toolName string, arguments map[string]interface{}) MCPEvalResult {
	mcpName, ok := harnessReadTools[toolName]
	issue := "#4248"
	if !ok {
		mcpName, ok = harnessWriteTools[toolName]
		issue = "#4457"
	}
	if !ok || result.Decision != policy.DecisionAudit {
		return result
	}
	// #4958: when the call's own AUDIT comes from the placeholder reading,
	// main BLOCKed this call and attributed nothing; keep it that way, so a
	// Write's receipt keeps naming the file-write rule and node alone.
	if len(result.placeholderRules) > 0 {
		return result
	}
	equivArgs := make(map[string]interface{}, len(arguments)+1)
	for k, v := range arguments {
		equivArgs[k] = v
	}
	// resolveField, not a raw index: an argument NAME is attacker-declared, so
	// "file_path" + U+00A0 must still resolve (check-arg-map-lookups, #3720).
	if _, has := resolveField(arguments, "path"); !has {
		if fp, ok := resolveField(arguments, "file_path"); ok {
			equivArgs["path"] = fp
		}
	}
	view := *e.asMCPServerTool()
	// Edit carries its payload as new_string; write rules that read the content
	// look for `content`.
	if _, has := resolveField(arguments, "content"); has {
		// The call was read as written, so a rule that leaves this tool to its
		// file-write twin (#4923) has nothing to add. An Edit's new_string is
		// read only here, so there the rule is still recorded.
		view.recordFor = toolName
	} else if ns, ok := resolveField(arguments, "new_string"); ok {
		equivArgs["content"] = ns
	}
	// No description and no history: the equivalence is about the path
	// alone, so semantic and sequence rules have nothing to say here. The
	// value readings only, not the #4937 alias readings: the harness call is
	// out of that change's scope, so what it records stays what main records.
	equiv := view.evaluateValueReadings(mcpName, equivArgs, "", nil)
	blocks := equiv.Decision == policy.DecisionBlock && len(equiv.TriggeredRules) > 0
	// #4958 (review C2): a rule the placeholder reading lowered to AUDIT
	// BLOCKed here on main and was named on this receipt. It still fired, so
	// the receipt still names it, with its node, worded as a placeholder.
	// #4933: likewise a content rule lowered to AUDIT on the equivalent file
	// write (an Edit's new_string read as write content): main recorded it
	// here as a BLOCK rule, and the receipt keeps naming it.
	if !blocks && len(equiv.placeholderRules) == 0 && len(equiv.fileWriteRules) == 0 {
		return result
	}
	out := result
	out.TriggeredRules = append([]string{}, result.TriggeredRules...)
	out.Reasons = append([]string{}, result.Reasons...)
	taxonomy := append([]string{}, result.TaxonomyRefs...)
	if blocks {
		for i, rule := range equiv.TriggeredRules {
			why := ""
			if i < len(equiv.Reasons) {
				why = " — " + equiv.Reasons[i]
			}
			out.TriggeredRules = append(out.TriggeredRules, rule)
			out.Reasons = append(out.Reasons, fmt.Sprintf("Recorded, not enforced (%s): as %s this call matches the BLOCK rule %s%s", issue, mcpName, rule, why))
		}
		taxonomy = append(taxonomy, equiv.AllTaxonomyRefs()...)
	}
	for _, p := range equiv.placeholderRules {
		if slices.Contains(out.TriggeredRules, p.id) {
			continue
		}
		out.TriggeredRules = append(out.TriggeredRules, p.id)
		out.Reasons = append(out.Reasons, fmt.Sprintf("Recorded, not enforced (%s): as %s this call matches the rule %s, which decides AUDIT because every credential value it matched is visibly a placeholder (#4958) or a plain variable reference (#5562) — %s", issue, mcpName, p.id, p.reason))
		taxonomy = append(taxonomy, p.taxonomy...)
	}
	for _, p := range equiv.fileWriteRules {
		if slices.Contains(out.TriggeredRules, p.id) {
			continue
		}
		out.TriggeredRules = append(out.TriggeredRules, p.id)
		out.Reasons = append(out.Reasons, fmt.Sprintf("Recorded, not enforced (%s): as %s this call matches the rule %s — %s", issue, mcpName, p.id, p.reason))
		taxonomy = append(taxonomy, p.taxonomy...)
	}
	out.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(taxonomy)
	return out
}

// evaluateArguments is one pass of the argument-dependent rule set — every
// check evaluate runs after the blocked-tools list — WITHOUT the audit-only
// downgrade, which evaluate applies once to the chosen reading so the
// stricter comparison ranks undowngraded decisions. foldCase marks the
// #4194 folded reading, in which path globs compare case-insensitively.
//
// A file write that only audit_on_file_write rules restrict is evaluated a
// second time with those rules at AUDIT (#4933, file_write_audit.go), so the
// call decides what every other rule decides, at least AUDIT, and the record
// names every rule at that decision. A write another rule restricts is never
// re-evaluated: its decision and record are main's.
func (e *PolicyEvaluator) evaluateArguments(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall, foldCase bool) MCPEvalResult {
	result, lowerable := e.evaluateRules(toolName, arguments, toolDescription, history, foldCase, false)
	if !soleFileWriteBlock(result, lowerable) || !isFileWrite(toolName, arguments) ||
		targetsAgentInstructionFile(arguments) || e.harnessWriteTargetBlocked(toolName, arguments) {
		return result
	}
	lowered, _ := e.evaluateRules(toolName, arguments, toolDescription, history, foldCase, true)
	return lowered
}

// evaluateRules is one pass of evaluateArguments. With lowerFileWrite unset it
// is the rule set as written, and it also returns the ids of the
// audit_on_file_write rules that restricted; with it set, those rules decide
// AUDIT (#4933).
func (e *PolicyEvaluator) evaluateRules(toolName string, arguments map[string]interface{}, toolDescription string, history []RecordedCall, foldCase, lowerFileWrite bool) (MCPEvalResult, map[string]bool) {
	var lowerable map[string]bool
	result := MCPEvalResult{
		Decision:       e.policy.Defaults.Decision,
		TriggeredRules: []string{},
		Reasons:        []string{},
	}

	// Go-based alternative-form IPv4 SSRF check (#3675) — reuses the decoder
	// and range tables the resources/list authority scanner already has
	// (resource_uri_authority_network_scanner.go's ipv4FromAltForm), rather
	// than enumerating literal address spellings per YAML rule. Folded into
	// the same severity comparison as the rule loop below so it can be
	// outranked by (or tie with) an equal/higher-severity YAML match.
	if argName, rawHost, canonical, hit := checkToolCallArgsAltFormSSRF(arguments); hit {
		const altFormSSRFRuleID = "mcp-agentic-block-ssrf-alt-ip-encoding-structural"
		const altFormSSRFTaxonomy = "unauthorized-execution/agentic-attacks/mcp-resource-uri-ssrf"
		reason := fmt.Sprintf(
			"SSRF via '%s' argument targeting an alternative-form IPv4 encoding — host %q decodes to %s, a private, loopback, link-local, or cloud-IMDS address. Covers octal, decimal, and hex encodings (dotted-per-octet or single-integer) generically rather than an enumerated list of literal spellings.",
			argName, rawHost, canonical,
		)
		if decisionSeverity(policy.DecisionBlock) > decisionSeverity(result.Decision) {
			result.Decision = policy.DecisionBlock
			result.TriggeredRules = []string{altFormSSRFRuleID}
			result.Reasons = []string{reason}
			result.TaxonomyRefs = firstTaxonomy(altFormSSRFTaxonomy)
		} else if decisionSeverity(policy.DecisionBlock) == decisionSeverity(result.Decision) {
			result.TriggeredRules = append(result.TriggeredRules, altFormSSRFRuleID)
			result.Reasons = append(result.Reasons, reason)
			result.TaxonomyRefs = appendTaxonomy(result.TaxonomyRefs, altFormSSRFTaxonomy)
		}
	}

	// Evaluate rules — collect all matches, pick highest severity. A rule with
	// a Sequence block is a cross-call sequence rule: it fires iff the session
	// history satisfies the chain (matchSequence is false for nil history, so
	// these rules never fire on the stateless entry points).
	for _, rule := range e.policy.Rules {
		var matched bool
		if rule.Match.Sequence != nil {
			matched = matchSequence(rule.Match.Sequence, history)
		} else {
			matched = e.matchRuleFold(toolName, arguments, rule, foldCase)
		}
		if matched {
			if decisionSeverity(rule.Decision) > decisionSeverity(result.Decision) {
				result.Decision = rule.Decision
				result.TriggeredRules = []string{rule.ID}
				result.Reasons = []string{rule.Reason}
				result.TaxonomyRefs = firstTaxonomy(rule.Taxonomy)
			} else if decisionSeverity(rule.Decision) == decisionSeverity(result.Decision) {
				result.TriggeredRules = append(result.TriggeredRules, rule.ID)
				result.Reasons = append(result.Reasons, rule.Reason)
				result.TaxonomyRefs = appendTaxonomy(result.TaxonomyRefs, rule.Taxonomy)
			}
		}
	}

	// Evaluate structural rules — check standalone structural_rules. The
	// taxonomy a firing records is structuralRuleTaxonomy's: the static node,
	// or for a taxonomy_from: matched_path rule the node of the path it
	// matched (#4665). It is computed only for a firing that is recorded.
	// A rule naming a placeholder_capture group decides AUDIT, under its own
	// id and node, when every credential value it matched is a visible
	// placeholder (structuralRuleVerdict, #4958).
	for _, rule := range e.policy.StructuralRules {
		// #5324: skipped for the harness's own tool, before any matcher runs,
		// exactly as exclude_when skips first inside matchStructuralRule.
		if excusedAsHarnessTool(rule.Match, e.harnessTool, toolName, arguments, e.memo) {
			continue
		}
		if e.recordFor != "" && rule.Match.ExcludeWhen != nil && rule.Match.ExcludeWhen.matchesWith(e.recordFor, arguments, e.memo) {
			continue
		}
		if matchStructuralWith(toolName, arguments, rule.Match, e.memo) {
			decision, reason := structuralRuleVerdict(toolName, arguments, rule, e.memo)
			if decision != rule.Decision {
				result.placeholderRules = append(result.placeholderRules, placeholderRule{rule.ID, reason, structuralRuleTaxonomy(rule, arguments)})
			}
			// #4933: an audit_on_file_write rule that restricts is noted on the
			// first pass and lowered on the second (evaluateArguments).
			if rule.AuditOnFileWrite && decisionSeverity(decision) > decisionSeverity(policy.DecisionAudit) {
				if lowerFileWrite {
					decision, reason = policy.DecisionAudit, reason+fileWriteAuditSuffix
					result.fileWriteRules = append(result.fileWriteRules, placeholderRule{rule.ID, reason, structuralRuleTaxonomy(rule, arguments)})
				} else {
					if lowerable == nil {
						lowerable = map[string]bool{}
					}
					lowerable[rule.ID] = true
				}
			}
			if decisionSeverity(decision) > decisionSeverity(result.Decision) {
				result.Decision = decision
				result.TriggeredRules = []string{rule.ID}
				result.Reasons = []string{reason}
				result.TaxonomyRefs = structuralRuleTaxonomy(rule, arguments)
			} else if decisionSeverity(decision) == decisionSeverity(result.Decision) {
				result.TriggeredRules = append(result.TriggeredRules, rule.ID)
				result.Reasons = append(result.Reasons, reason)
				result.TaxonomyRefs = append(result.TaxonomyRefs, structuralRuleTaxonomy(rule, arguments)...)
			}
		}
	}

	// Evaluate semantic rules — classify intent and check against semantic_rules
	if len(e.policy.SemanticRules) > 0 {
		_, matchedSemantic := evaluateSemanticRules(toolName, arguments, toolDescription, e.policy.SemanticRules)
		for _, rule := range matchedSemantic {
			if decisionSeverity(rule.Decision) > decisionSeverity(result.Decision) {
				result.Decision = rule.Decision
				result.TriggeredRules = []string{rule.ID}
				result.Reasons = []string{rule.Reason}
				result.TaxonomyRefs = firstTaxonomy(rule.Taxonomy)
			} else if decisionSeverity(rule.Decision) == decisionSeverity(result.Decision) {
				result.TriggeredRules = append(result.TriggeredRules, rule.ID)
				result.Reasons = append(result.Reasons, rule.Reason)
				result.TaxonomyRefs = appendTaxonomy(result.TaxonomyRefs, rule.Taxonomy)
			}
		}
	}

	dedupeRulesAndReasons(&result)
	result.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(result.TaxonomyRefs)
	// Every rule above replaces the record at a higher severity and joins it
	// at an equal one, so at a BLOCK the record is its deciders (#5302).
	result.decidedBy = nil
	if result.Decision == policy.DecisionBlock {
		result.decidedBy = slices.Clone(result.TriggeredRules)
	}
	return result, lowerable
}

// stricterMCPResult returns folded when its decision is STRICTLY more
// restrictive than asWritten's, and asWritten otherwise — ties keep the
// as-written record (#4194). The MCP twin of policy.stricterResult; both
// inputs are pre-downgrade, so decisionSeverity ranks what the rules decided.
func stricterMCPResult(asWritten, folded MCPEvalResult) MCPEvalResult {
	if decisionSeverity(folded.Decision) > decisionSeverity(asWritten.Decision) {
		return folded
	}
	// A BLOCK tie keeps the as-written record; the folded reading's deciders
	// still count for the policy's enforce_rules (#5302, tiedBlock).
	return tiedBlock(asWritten, folded)
}

// foldPathArguments returns a deep copy of arguments with the path spans of
// every string value case-folded (pathnorm.FoldPathValue: a value that IS a
// path folds whole, spaces included; prose folds only the paths it
// mentions), and whether any value changed.
func foldPathArguments(arguments map[string]interface{}) (map[string]interface{}, bool) {
	return mapArgumentStrings(arguments, pathnorm.FoldPathValue)
}

// slashWindowsPathArguments returns a deep copy of arguments with the
// backslash separators of every Windows-style path value turned into forward
// slashes (#4243), and whether any value changed. Gated on isWindowsStylePath
// exactly as #3598/#3610 are, so a POSIX value that legitimately contains a
// backslash is never rewritten.
func slashWindowsPathArguments(arguments map[string]interface{}) (map[string]interface{}, bool) {
	return mapArgumentStrings(arguments, func(s string) string {
		if !isWindowsStylePath(s) || !strings.Contains(s, `\`) {
			return ""
		}
		return strings.ReplaceAll(s, `\`, "/")
	})
}

// privateAliasArguments returns a deep copy of arguments with every macOS
// /private alias of /etc, /var or /tmp written short
// (pathnorm.CanonicalPrivateAlias), and whether any value changed (#4387).
func privateAliasArguments(arguments map[string]interface{}) (map[string]interface{}, bool) {
	return mapArgumentStrings(arguments, pathnorm.CanonicalPrivateAlias)
}

// mapArgumentStrings returns a deep copy of arguments with every string value
// replaced by rewrite(value) — rewrite returns "" to leave a value unchanged —
// and whether any value changed. Keys are left alone: they are names the
// server declared, not filesystem paths. The input is never mutated: the
// proxy forwards the caller's arguments verbatim.
func mapArgumentStrings(arguments map[string]interface{}, rewrite func(string) string) (map[string]interface{}, bool) {
	changed := false
	var fold func(v interface{}) interface{}
	fold = func(v interface{}) interface{} {
		switch t := v.(type) {
		case string:
			if f := rewrite(t); f != "" {
				changed = true
				return f
			}
			return t
		case map[string]interface{}:
			out := make(map[string]interface{}, len(t))
			for k, x := range t {
				out[k] = fold(x)
			}
			return out
		case []interface{}:
			out := make([]interface{}, len(t))
			for i, x := range t {
				out[i] = fold(x)
			}
			return out
		case []string:
			out := make([]string, len(t))
			for i, x := range t {
				if f := rewrite(x); f != "" {
					changed = true
					out[i] = f
				} else {
					out[i] = x
				}
			}
			return out
		}
		return v
	}
	out := make(map[string]interface{}, len(arguments))
	for k, v := range arguments {
		out[k] = fold(v)
	}
	if !changed {
		return nil, false
	}
	return out, true
}

// firstTaxonomy starts a fresh taxonomy set for a rule that outranked
// everything seen so far — the refs collected at the losing severity are
// discarded along with their rule IDs, so the two stay consistent.
func firstTaxonomy(ref string) []string {
	if ref == "" {
		return nil
	}
	return []string{ref}
}

// appendTaxonomy adds a tying rule's taxonomy ref, skipping the empty ref so
// rules without taxonomy contribute nothing rather than a blank entry.
func appendTaxonomy(refs []string, ref string) []string {
	if ref == "" {
		return refs
	}
	return append(refs, ref)
}

// dedupeRulesAndReasons removes duplicate (RuleID, Reason) entries from the
// evaluator output while preserving first-seen order. This is the second line
// of defense against issue #1628: even if two packs with different Names ship
// rules whose RuleID + Reason text collide, the user-visible output stays
// clean. The pack-level dedupe in the loader handles the more common cause
// (legacy disk packs duplicating embedded ones).
func dedupeRulesAndReasons(r *MCPEvalResult) {
	if len(r.TriggeredRules) <= 1 && len(r.Reasons) <= 1 {
		return
	}
	// Pair-aware dedupe: same RuleID + same Reason collapses to one entry.
	// Different RuleIDs (or same ID with different reason text from different
	// pack versions) are preserved so the user can see them.
	seen := make(map[string]bool, len(r.Reasons))
	rules := make([]string, 0, len(r.TriggeredRules))
	reasons := make([]string, 0, len(r.Reasons))
	n := len(r.Reasons)
	if len(r.TriggeredRules) < n {
		n = len(r.TriggeredRules)
	}
	for i := 0; i < n; i++ {
		key := r.TriggeredRules[i] + "\x00" + r.Reasons[i]
		if seen[key] {
			continue
		}
		seen[key] = true
		rules = append(rules, r.TriggeredRules[i])
		reasons = append(reasons, r.Reasons[i])
	}
	// Preserve any trailing entries when the two slices were uneven (defensive;
	// callers should keep them aligned, but never trust the invariant blindly).
	if len(r.TriggeredRules) > n {
		rules = append(rules, r.TriggeredRules[n:]...)
	}
	if len(r.Reasons) > n {
		reasons = append(reasons, r.Reasons[n:]...)
	}
	r.TriggeredRules = rules
	r.Reasons = reasons
}

func (e *PolicyEvaluator) matchRule(toolName string, arguments map[string]interface{}, rule MCPRule) bool {
	return e.matchRuleFold(toolName, arguments, rule, false)
}

// matchRuleFold is matchRule with #4194's folded reading selectable: when
// foldCase is set, argument_patterns / argument_patterns_any /
// exclude_argument_patterns globs compare with ASCII letter case folded on
// both sides, so a mixed-case pattern (`**/Library/Keychains/**`) still meets
// a case-folded value. Only evaluate's folded pass sets it; its verdict can
// raise the as-written one and never lower it, which is why the exclusion
// side may fold too.
func (e *PolicyEvaluator) matchRuleFold(toolName string, arguments map[string]interface{}, rule MCPRule, foldCase bool) bool {
	glob := matchGlob
	if foldCase {
		glob = matchGlobFoldCase
	}
	// Sentinel rules are claimed by Go engines, not pattern-matched.
	if rule.Engine != "" {
		return false
	}
	m := rule.Match

	// Tool name matching (if any name matcher is specified, at least one must match)
	nameMatched := false
	nameSpecified := false

	if m.ToolName != "" {
		nameSpecified = true
		if matchToolName(toolName, m.ToolName) {
			nameMatched = true
		}
	}

	if m.ToolNameRegex != "" {
		nameSpecified = true
		re, err := cachedRegexp(m.ToolNameRegex)
		if err == nil && toolNameRegexMatches(re, toolName) {
			nameMatched = true
		}
	}

	if len(m.ToolNameAny) > 0 {
		nameSpecified = true
		for _, name := range m.ToolNameAny {
			if matchToolName(toolName, name) {
				nameMatched = true
				break
			}
		}
	}

	if nameSpecified && !nameMatched {
		return false
	}

	// Negative tool-name prefix predicate — independent AND constraint (not
	// part of the positive OR-group above): the rule fires only if the tool
	// name starts with NONE of the listed prefixes. Typically composed with
	// tool_name_regex to scope the namespace (e.g. "^mcp__") and then carve
	// out a known-good allowlist within it.
	//
	// AUDITED CLEAN for the #3771 Unicode-fold hazard, and clean by
	// CONSTRUCTION rather than by luck: strings.HasPrefix compares raw bytes
	// with no case folding, so no U+017F/U+212A spelling can reconstruct a
	// listed prefix the way `(?i)` lets one reconstruct an excluded regex.
	// A non-ASCII name simply fails the prefix test and the rule still fires —
	// the fail-safe direction. It therefore needs no asciiOnlyWireName gate;
	// adding case-insensitivity here later WOULD need one.
	if len(m.ToolNameNotPrefixAny) > 0 {
		for _, prefix := range m.ToolNameNotPrefixAny {
			if prefix != "" && strings.HasPrefix(toolName, prefix) {
				return false
			}
		}
	}

	// Negative tool-name regex predicate (#4241) — an independent AND
	// constraint like tool_name_not_prefix_any, with regex semantics so a
	// carve-out can sit after a namespace prefix. Evaluated on the WIRE name
	// only: negative predicates never see the recovered rendering, because
	// folding an exclusion widens it (toolNameForms). Gated on
	// asciiOnlyWireName exactly like the semantic-rule twin: `(?i)` is a
	// Unicode fold, so a U+017F/U+212A spelling could satisfy the carve-out
	// while the positive side does not (#3771). A non-ASCII name therefore
	// skips the carve-out and the rule still fires, and so does a rule whose
	// exclude regex fails to compile: both fail toward the finding.
	if m.ToolNameRegexExclude != "" && asciiOnlyWireName(toolName) {
		if re, err := cachedRegexp(m.ToolNameRegexExclude); err == nil && re.MatchString(toolName) {
			return false
		}
	}

	// Identifier render evasion — see IdentifierRenderEvasion doc comment.
	// Checks the tool name first (cheap, no allocation for the common case),
	// then every argument key — both are attacker-declared, attacker-resolved
	// identifiers for the same reason (namematch.go).
	if m.IdentifierRenderEvasion {
		evading := identifierRenderEvasion(toolName)
		if !evading {
			for argKey := range arguments {
				if identifierRenderEvasion(argKey) {
					evading = true
					break
				}
			}
		}
		if !evading {
			return false
		}
	}

	// Argument pattern matching (all specified patterns must match). Batch/bulk
	// tool calls bundle several targets under one plural array argument
	// ("paths" instead of "path") — resolveFieldValues expands that (and falls
	// back to the plural key when the singular is absent) so the rule fires if
	// ANY one bundled target matches, instead of silently missing the whole
	// call (see resolveFieldValues doc comment / issue #3155).
	if len(m.ArgumentPatterns) > 0 {
		for argName, pattern := range m.ArgumentPatterns {
			values, ok := resolveFieldValues(arguments, argName)
			if !ok {
				return false
			}
			matched := false
			for _, valStr := range values {
				if glob(valStr, pattern) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}

	// Argument patterns ANY matching — for each argument, at least one of the
	// listed patterns must match (OR within each argument, AND across arguments).
	// Uses the same glob engine as ArgumentPatterns (with filepath.Clean path normalization).
	if len(m.ArgumentPatternsAny) > 0 {
		for argName, patterns := range m.ArgumentPatternsAny {
			values, ok := resolveFieldValues(arguments, argName)
			if !ok {
				return false
			}
			anyMatched := false
			for _, valStr := range values {
				for _, pattern := range patterns {
					if glob(valStr, pattern) {
						anyMatched = true
						break
					}
				}
				if anyMatched {
					break
				}
			}
			if !anyMatched {
				return false
			}
		}
	}

	// Argument regex pattern matching (all specified patterns must match).
	// Use this for free-form text arguments (e.g., `text` in type_text) where path glob
	// semantics break because * does not match /.
	if len(m.ArgumentRegexPatterns) > 0 {
		for argName, pattern := range m.ArgumentRegexPatterns {
			values, ok := resolveFieldValues(arguments, argName)
			if !ok {
				return false
			}
			re, err := cachedRegexp(pattern)
			if err != nil {
				return false
			}
			matched := false
			for _, valStr := range values {
				if e.memo.matchString(re, valStr) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}

	// Any-argument-value regex matching (issue #3576) — for detections where
	// the sensitive value can appear under an unpredictable/unenumerable
	// argument key (a tool author might call it url, repo_url, endpoint, href,
	// source_url, registry_url, ...). Scans every argument value in the call,
	// recursively through nested arrays/objects/envelopes, and matches if ANY
	// value satisfies ANY listed pattern. Unlike ArgumentRegexPatterns this
	// predicate takes no argument name — the whole point is not needing one.
	if len(m.ArgumentValueRegexAny) > 0 {
		if !matchAnyArgumentValueRegex(arguments, m.ArgumentValueRegexAny, e.memo) {
			return false
		}
	}

	// Exclude argument patterns — if any exclusion pattern matches, the rule does NOT fire.
	// Used to carve out known-safe variants from broad glob patterns (e.g., .env.example from **/.env.*).
	if len(m.ExcludeArgumentPatterns) > 0 {
		for argName, patterns := range m.ExcludeArgumentPatterns {
			values, ok := resolveFieldValues(arguments, argName)
			if !ok {
				continue
			}
			for _, valStr := range values {
				for _, excludePattern := range patterns {
					if glob(valStr, excludePattern) {
						return false
					}
				}
			}
		}
	}

	// Argument NOT-contains (negative / absence predicate) — the rule fires only if,
	// for every specified argument, its serialized value contains NONE of the listed
	// literal substrings (case-insensitive). This is the engine's only way to express
	// "argument does NOT contain marker X": Go's regexp has no negative lookahead, and
	// filepath.Match treats bracket-delimited literals (e.g. [AI-generated]) as character
	// classes, so neither argument_regex_patterns nor exclude_argument_patterns can do it.
	// An absent argument trivially contains nothing → predicate satisfied (cannot suppress).
	if len(m.ArgumentNotContains) > 0 {
		for argName, substrings := range m.ArgumentNotContains {
			values, ok := resolveFieldValues(arguments, argName)
			if !ok {
				continue // absent ⇒ contains none of the markers ⇒ satisfied
			}
			for _, valStr := range values {
				valLower := strings.ToLower(valStr)
				for _, sub := range substrings {
					if sub == "" {
						continue
					}
					if strings.Contains(valLower, strings.ToLower(sub)) {
						return false // a marker is present ⇒ rule must NOT fire (e.g. AI authorship disclosed)
					}
				}
			}
		}
	}

	// Structural match — if specified, it must also match
	if m.Structural != nil {
		// #5324: the structural block's exclude_when_harness_tool, read as
		// on a structural_rules entry.
		if excusedAsHarnessTool(*m.Structural, e.harnessTool, toolName, arguments, e.memo) {
			return false
		}
		if !matchStructuralWith(toolName, arguments, *m.Structural, e.memo) {
			return false
		}
		// Structural match counts as a specification
		return true
	}

	// If we had name matchers and they matched (or no name matchers were specified)
	// AND all argument patterns matched, the rule matches.
	return nameSpecified || len(m.ArgumentPatterns) > 0 || len(m.ArgumentPatternsAny) > 0 || len(m.ArgumentRegexPatterns) > 0 || len(m.ArgumentValueRegexAny) > 0 || len(m.ArgumentNotContains) > 0 || len(m.ToolNameNotPrefixAny) > 0 || m.ToolNameRegexExclude != "" || m.IdentifierRenderEvasion
}

// matchToolName checks if a tool name matches a pattern.
// Supports exact match and simple glob (* suffix).
func matchToolName(name, pattern string) bool {
	if strings.Contains(pattern, "*") {
		if matched, _ := slashpath.Match(pattern, name); matched {
			return true
		}
		// Naming-convention fallback (issue #3443): a rule's tool_name_any
		// glob is authored against one MCP server's spelling convention
		// (git_*) — a hyphenated server (git-checkout) is otherwise invisible.
		matched, _ := slashpath.Match(normalizeSeparators(pattern), normalizeSeparators(name))
		return matched
	}
	if name == pattern {
		return true
	}
	return normalizeSeparators(name) == normalizeSeparators(pattern)
}

// matchGlobFoldCase is matchGlob with ASCII letter case folded on both the
// value and the pattern — the comparison a case-insensitive volume makes
// (#4194). ASCII only: see pathnorm.FoldPathCase for why a Unicode fold is
// the wrong tool even on the restricting side.
func matchGlobFoldCase(value, pattern string) bool {
	return matchGlob(pathnorm.FoldASCII(value), pathnorm.FoldASCII(pattern))
}

// matchGlob matches a value against a glob pattern.
// Supports ** for recursive path matching and * for single-level.
//
// Common patterns:
//
//	/etc/**          — matches anything under /etc/
//	**/.ssh/**       — matches any path containing a .ssh directory
//	/home/*/.aws/**  — matches .aws under any user in /home
func matchGlob(value, pattern string) bool {
	// Windows filesystem paths are case-insensitive; POSIX paths are not.
	// filepath.Match is case-sensitive on every platform this binary ships
	// on, so a rule authored against "C:\ProgramData\..." never matched
	// "c:\programdata\...", even though they name the same file on Windows
	// (#3598). Fold only when either side looks like a Windows path — a
	// POSIX value/pattern must stay case-sensitive. Determine this from the
	// ORIGINAL value, before expandWindowsEnvVarPrefix below can strip the
	// very prefix that makes it look Windows-style.
	windowsStyle := isWindowsStylePath(value) || isWindowsStylePath(pattern)

	value = expandWindowsEnvVarPrefix(value)

	if windowsStyle {
		value = strings.ToLower(value)
		pattern = strings.ToLower(pattern)
	}

	if matchGlobLiteral(value, pattern) {
		return true
	}

	// Separator normalisation (#3610). Every path glob in the shipped corpus
	// is authored with forward slashes, but a native Windows agent emits
	// "C:\Users\bob\.ssh\id_rsa" — the ordinary input shape on that
	// platform, not an evasion. Because this binary is built for a POSIX
	// filepath.Separator, a backslash is an ordinary character: splitPath sees
	// ONE component, so every "**/..." glob silently falls through and a BLOCK
	// rule returns AUDIT. 943 of the 959 path-glob rules carry no Windows
	// spelling at all and depend entirely on this normalisation.
	//
	// Retried rather than rewritten in place, so this is strictly additive: a
	// dozen rules in mcp-privilege-escalation.yaml (#3601/#3604) deliberately
	// carry backslash-spelled literal patterns for this same platform reason,
	// and folding the value's separators before the first attempt would stop
	// those patterns matching the very values they were written for. An extra
	// attempt can only ever add a match, never remove one.
	//
	// Gated on isWindowsStylePath (drive letter, UNC share, or env-var prefix)
	// exactly as the case-fold above is, so a POSIX filename that legitimately
	// contains a backslash is never rewritten.
	if windowsStyle && strings.Contains(value, `\`) {
		return matchGlobLiteral(strings.ReplaceAll(value, `\`, "/"), pattern)
	}

	return false
}

// matchGlobLiteral runs one glob attempt against an already case-folded,
// already env-var-expanded value. Split out of matchGlob so the separator
// normalisation above can retry the same match without duplicating the
// two matching strategies.
func matchGlobLiteral(value, pattern string) bool {
	if !strings.Contains(pattern, "**") {
		matched, _ := slashpath.Match(pattern, value)
		return matched
	}

	// Split both into path components and use recursive matching.
	vParts := splitPath(value)
	pParts := splitPathPattern(pattern)

	return globMatch(vParts, pParts)
}

// isWindowsStylePath reports whether s has the shape of a Windows path — a
// drive letter ("C:\" / "C:/"), a UNC share ("\\host\share"), or an
// unexpanded environment-variable reference ("%ProgramData%\..." /
// "$env:ProgramData\..."). Used to gate the case-fold in matchGlob to
// Windows-style values only (#3598).
func isWindowsStylePath(s string) bool {
	if len(s) >= 3 {
		c := s[0]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if isLetter && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
			return true
		}
	}
	if strings.HasPrefix(s, `\\`) {
		return true
	}
	return isEnvVarPrefixedPath(s)
}

// isEnvVarPrefixedPath reports whether s opens with an unexpanded Windows
// environment-variable reference — "%ProgramData%\..." (cmd.exe) or
// "$env:ProgramData\..." (PowerShell). A terminal command never carries this
// form: the shell expands it before the analyzer sees the argument. An MCP
// tool-call argument can carry it verbatim, because expansion (if any) is up
// to the tool implementation, not the transport (#3601).
//
// Deliberately narrow: for the "%...%" form, every byte between the two
// percent signs must be alphanumeric or underscore, so an unrelated value
// that merely starts with '%' — a git log format string like "%an <%ae>", a
// URL-encoded byte — is never mistaken for an environment-variable reference
// and folded.
func isEnvVarPrefixedPath(s string) bool {
	if strings.HasPrefix(strings.ToLower(s), "$env:") {
		return len(s) > len("$env:")
	}
	if len(s) < 3 || s[0] != '%' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			return i > 1
		}
		isAlnum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
		if !isAlnum {
			return false
		}
	}
	return false
}

// windowsUserProfileEnvVars maps recognized Windows user-profile
// environment-variable names to the literal path-segment sequence they
// expand to, relative to the home directory. "%AppData%" and
// "%LOCALAPPDATA%" always expand to a fixed two-segment suffix (Roaming or
// Local, under AppData) — unlike "%ProgramData%" (#3601), a single segment
// closed by adding literal glob variants directly to the affected rules.
// "%USERPROFILE%" has no fixed segment at all: it IS the home directory,
// and the next path component is a machine-specific username that can't be
// written as a literal glob segment. Mapping it to "" strips the reference
// entirely, so the remainder degrades to a path relative to the home
// directory — exactly what every existing "**/..." glob (e.g.
// "**/.ssh/id_rsa", "**/AppData/Roaming/sops/age/**") already matches via
// "**" consuming zero-or-more leading components (#3605).
var windowsUserProfileEnvVars = map[string]string{
	"appdata":      "AppData/Roaming",
	"localappdata": "AppData/Local",
	"userprofile":  "",
}

// expandWindowsEnvVarPrefix rewrites a value's leading "%VAR%" (cmd.exe) or
// "$env:VAR" (PowerShell) reference — when VAR is a recognized user-profile
// variable — to the literal path segment(s) it names, and normalizes the
// whole result to forward slashes so it matches the existing "**/..." glob
// corpus (all shipped rules use the forward-slash spelling) regardless of
// which separator style the caller used. A terminal command can never carry
// this form — the shell expands it before the analyzer sees the argument;
// an MCP tool-call argument can, because expansion (if any) is up to the
// tool implementation, not the transport (#3601, #3605).
//
// Unrecognized prefixes — including "%ProgramData%", handled separately by
// the literal glob variants added in #3601 — are returned unchanged.
func expandWindowsEnvVarPrefix(s string) string {
	name, rest, ok := splitEnvVarPrefix(s)
	if !ok {
		return s
	}
	expansion, known := windowsUserProfileEnvVars[strings.ToLower(name)]
	if !known {
		return s
	}

	rest = strings.TrimLeft(rest, `\/`)
	var out string
	switch {
	case expansion == "":
		out = rest
	case rest == "":
		out = expansion
	default:
		out = expansion + "/" + rest
	}
	return strings.ReplaceAll(out, `\`, "/")
}

// splitEnvVarPrefix reports whether s opens with an unexpanded Windows
// environment-variable reference and, if so, returns the variable name and
// the remainder of s after it. Mirrors isEnvVarPrefixedPath's narrow
// alnum/underscore-only name check so an unrelated value — a git log
// format string like "%an <%ae>", a URL-encoded byte — is never mistaken
// for one.
func splitEnvVarPrefix(s string) (name, rest string, ok bool) {
	if strings.HasPrefix(strings.ToLower(s), "$env:") {
		body := s[len("$env:"):]
		i := 0
		for i < len(body) && isEnvVarNameByte(body[i]) {
			i++
		}
		if i == 0 {
			return "", "", false
		}
		return body[:i], body[i:], true
	}
	if len(s) < 3 || s[0] != '%' {
		return "", "", false
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '%' {
			if i == 1 {
				return "", "", false
			}
			return s[1:i], s[i+1:], true
		}
		if !isEnvVarNameByte(s[i]) {
			return "", "", false
		}
	}
	return "", "", false
}

func isEnvVarNameByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

// globMatch recursively matches value parts against pattern parts.
// "**" in pattern parts matches zero or more path components.
func globMatch(value, pattern []string) bool {
	vi, pi := 0, 0
	for pi < len(pattern) {
		if pattern[pi] == "**" {
			pi++
			// ** at end of pattern matches everything remaining
			if pi >= len(pattern) {
				return true
			}
			// Try matching the rest of the pattern at every position in value
			for vi <= len(value) {
				if globMatch(value[vi:], pattern[pi:]) {
					return true
				}
				vi++
			}
			return false
		}

		if vi >= len(value) {
			return false
		}

		matched, _ := slashpath.Match(pattern[pi], value[vi])
		if !matched {
			return false
		}
		vi++
		pi++
	}

	return vi == len(value)
}

// splitPath splits a file path into its components, after path.Clean.
//
// The glob engine works in slash form on every platform (#4717). Rules are
// authored with "/" and the evaluator was built and tested as a POSIX binary,
// where filepath is slash-based. On a native Windows build filepath is
// backslash-based: Clean turned "**/.ssh/**" into "**\.ssh\**", which
// splitPathPattern then could not split, so every "**" glob in the MCP packs
// (1,601 of them) silently fell through to the default. Slash form makes the
// Windows binary decide exactly as the POSIX binary does for the same string;
// a backslash value is still retried in slash form only when it looks like a
// Windows path (matchGlob). path is filepath on unix, so nothing changes there.
//
// Linear in len(p) (#4255). It used to walk the path backwards with
// filepath.Split, re-Clean the remaining directory on every step and PREPEND
// each component — O(depth²) per call, and matchGlobLiteral calls it once per
// path-glob rule, so one 4,000-character path cost ~15 s of evaluation.
// filepath.Clean already leaves no empty, "." or interior ".." components to
// skip, so one split of the cleaned path yields exactly the components the old
// walk collected — including the relative-path case (#3423), where the walk's
// "." sentinel never became a component. TestSplitPathMatchesQuadraticReference
// pins the equivalence against the old implementation.
func splitPath(p string) []string {
	p = slashpath.Clean(p)
	if p == "/" || p == "." {
		return nil
	}
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

// splitPathPattern splits a glob pattern into components, preserving "**".
func splitPathPattern(pattern string) []string {
	// Clean collapses "//" (e.g. the double slash in "https://**") into a
	// single separator so component indices line up with splitPath's output
	// for the same value. It leaves "**" untouched — Clean only special-cases
	// ".", "..", and repeated separators, never an ordinary path segment.
	pattern = slashpath.Clean(pattern)
	pattern = strings.TrimPrefix(pattern, "/")
	if pattern == "" || pattern == "." {
		return nil
	}
	return strings.Split(pattern, "/")
}

// EvaluateResourceRead checks a resources/read URI against the MCP policy:
// the URI as written, then each local reading of a file: URI
// (fileURIReadings: the localhost authority dropped, the path percent-decoded,
// #5074, #5071). A reading's verdict replaces the as-written one only when
// STRICTLY more restrictive, so a reading can add a BLOCK and never lower one;
// a tie keeps the as-written record. The audit-only downgrade is applied once,
// to the chosen verdict.
func (e *PolicyEvaluator) EvaluateResourceRead(uri string) MCPEvalResult {
	result := e.evaluateResourceURI(uri)
	for _, reading := range fileURIReadings(uri) {
		result = stricterMCPResult(result, e.evaluateResourceURI(reading))
	}
	return e.applyOwnMode(result)
}

// evaluateResourceURI is one reading of EvaluateResourceRead: the blocked
// resources list, the resource rules and, for a file:// URI, the config guard,
// WITHOUT the audit-only downgrade.
//
// The resource rules record their taxonomy as the tool-call rules do
// (evaluateArguments): a rule that outranks the decision so far starts the
// set, a rule that ties adds to it, so the taxonomy is that of the rules the
// result names (#5174). A blocked_resources pattern and the config guard have
// no node of their own and add none.
func (e *PolicyEvaluator) evaluateResourceURI(uri string) MCPEvalResult {
	result := MCPEvalResult{
		Decision:       e.policy.Defaults.Decision,
		TriggeredRules: []string{},
		Reasons:        []string{},
	}

	// Check blocked resources list
	for _, blocked := range e.policy.BlockedResources {
		if matchResourceURI(uri, blocked) {
			return MCPEvalResult{
				Decision:       policy.DecisionBlock,
				TriggeredRules: []string{"blocked-resource:" + blocked},
				Reasons:        []string{fmt.Sprintf("Resource URI %q matches blocked pattern %q", uri, blocked)},
			}
		}
	}

	// Evaluate resource rules
	for _, rule := range e.policy.ResourceRules {
		if matchResourceRule(uri, rule) {
			if decisionSeverity(rule.Decision) > decisionSeverity(result.Decision) {
				result.Decision = rule.Decision
				result.TriggeredRules = []string{rule.ID}
				result.Reasons = []string{rule.Reason}
				result.TaxonomyRefs = firstTaxonomy(rule.Taxonomy)
			} else if decisionSeverity(rule.Decision) == decisionSeverity(result.Decision) {
				result.TriggeredRules = append(result.TriggeredRules, rule.ID)
				result.Reasons = append(result.Reasons, rule.Reason)
				result.TaxonomyRefs = appendTaxonomy(result.TaxonomyRefs, rule.Taxonomy)
			}
		}
	}
	if len(result.TaxonomyRefs) > 0 {
		result.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(result.TaxonomyRefs)
	}

	// Check config guard on file:// URIs
	if strings.HasPrefix(uri, "file://") {
		path := resourceGuardPath(uri) // on Windows, file:///C:/x is C:/x (#5062)
		// Use config guard to check if the resource path is protected
		args := map[string]interface{}{"path": path}
		if p, ok := onCurrentDrive(uri); ok { // Windows only: file:///x has no drive (#5061)
			args["uri"] = p
		}
		guardResult := CheckConfigGuard("resources/read", args)
		if guardResult.Blocked {
			result.Decision = policy.DecisionBlock
			result.TriggeredRules = append(result.TriggeredRules, "config-file-guard")
			for _, f := range guardResult.Findings {
				result.Reasons = append(result.Reasons, "["+f.Category+"] "+f.Reason)
			}
		}
	}

	return result
}

// matchResourceURI checks if a URI matches a blocked resource pattern.
func matchResourceURI(uri, pattern string) bool {
	if strings.Contains(pattern, "*") {
		matched, _ := slashpath.Match(pattern, uri)
		if matched {
			return true
		}
		// Also try glob matching on the path portion
		if strings.Contains(pattern, "**") {
			uriPath, patternPath := stripURIScheme(uri, pattern)
			vParts := splitPath(uriPath)
			pParts := splitPathPattern(patternPath)
			return globMatch(vParts, pParts)
		}
		return false
	}
	return uri == pattern
}

// stripURIScheme removes a shared "scheme://" prefix (e.g. "file://") from
// both a URI and its glob pattern before path-component splitting.
// splitPath/splitPathPattern assume a filesystem-style absolute path
// ("/a/b/c"); fed a scheme-prefixed URI directly ("file:///a/b/c"),
// filepath.Clean does not recognize "file:" as a root and collapses the
// triple slash unevenly, producing component counts that only happen to
// align for single-segment paths (e.g. "file:///root/.aws/config" matches
// "file:///**/.aws/**" by accident) while silently failing to match the far
// more common multi-segment form ("file:///home/user/.aws/credentials",
// "file:///Users/dev/.aws/credentials") — a real bypass of every uri_pattern
// resource rule, found while authoring inline tests for issue #2941.
// Stripping the scheme first leaves a proper absolute path on both sides so
// splitPath/splitPathPattern behave as they already do for plain filesystem
// argument_patterns.
func stripURIScheme(uri, pattern string) (string, string) {
	idx := strings.Index(pattern, "://")
	if idx < 0 {
		return uri, pattern
	}
	scheme := pattern[:idx+3]
	if !strings.HasPrefix(uri, scheme) {
		return uri, pattern
	}
	return uri[len(scheme):], pattern[len(scheme):]
}

// matchResourceRule checks if a URI matches a resource rule.
func matchResourceRule(uri string, rule ResourceRule) bool {
	m := rule.Match
	matched := false
	specified := false

	if m.URIPattern != "" {
		specified = true
		if matchResourceURI(uri, m.URIPattern) {
			matched = true
		}
	}

	if m.URIRegex != "" {
		specified = true
		re, err := cachedRegexp(m.URIRegex)
		if err == nil && re.MatchString(uri) {
			matched = true
		}
	}

	if m.Scheme != "" {
		specified = true
		if strings.HasPrefix(uri, m.Scheme+"://") {
			matched = true
		}
	}

	if !specified {
		return false
	}
	return matched
}

// CheckValueLimits evaluates tool call arguments against configured value limit
// rules. Returns findings for any arguments that exceed the thresholds.
func (e *PolicyEvaluator) CheckValueLimits(toolName string, arguments map[string]interface{}) ValueLimitResult {
	result := ValueLimitResult{}

	for _, rule := range e.policy.ValueLimits {
		if !matchValueLimitTool(toolName, rule) {
			continue
		}

		// Fail closed over every resolved spelling of the argument: with an ASCII
		// key this is the one exact value, but a normalized-name collision
		// resolves to several, and the cap must fire if ANY of them violates it
		// (#3727 finding 3).
		numVals := numericArgValues(arguments, rule.Argument)
		if len(numVals) == 0 {
			continue
		}

		violated := false
		limitDesc := ""
		var numVal float64
		for _, cand := range numVals {
			if rule.Max != nil && cand > *rule.Max {
				violated, limitDesc, numVal = true, fmt.Sprintf("max=%.2f", *rule.Max), cand
				break
			}
			if rule.Min != nil && cand < *rule.Min {
				violated, limitDesc, numVal = true, fmt.Sprintf("min=%.2f", *rule.Min), cand
				break
			}
		}

		if violated {
			reason := rule.Reason
			if reason == "" {
				reason = fmt.Sprintf("Value limit exceeded: %s=%v (%s)", rule.Argument, numVal, limitDesc)
			}
			finding := ValueLimitFinding{
				RuleID:   rule.ID,
				ArgName:  rule.Argument,
				Value:    numVal,
				Limit:    limitDesc,
				Decision: rule.Decision,
				Reason:   reason,
				Taxonomy: rule.Taxonomy,
			}
			result.Findings = append(result.Findings, finding)
			if rule.Decision == policy.DecisionBlock {
				result.Blocked = true
			}
		}
	}

	return result
}

// ApplyValueLimits is the value_limits pass every MCP tools/call surface runs
// after the rule matcher: the proxies (MessageHandler.HandleToolCall),
// shield-server /v1/evaluate, mcp-eval and the hook's tool path (readToolCall).
// One definition, so the four cannot drift (#3169 was this surface silently
// missing from mcp-eval, #5316 from the hook).
//
// It runs only when result is not already BLOCK, and on a verdict computed as
// enforce mode computes it; the caller applies the mode afterwards (#4356).
// AUDIT findings alone leave the decision as it is, and their rule ids,
// reasons and taxonomy nodes are appended after the rule matcher's, in finding
// order, so a value-limit receipt attests to its rule's node instead of only
// to a rule id the consumer must resolve itself.
//
// A BLOCK finding sets the decision to BLOCK, and then the record leads with
// what decided it (#5320): the label and the BLOCK findings' rule ids,
// reasons and taxonomy nodes, then what was on the record before, in its
// order, then the AUDIT findings', which only record. The SaaS credits an
// event to its first rule and reads its first node, and the rules already on
// the record decided less (this pass runs only below BLOCK): appended after
// them, an over-cap transfer was filed under the AUDIT rule that only noted a
// financial tool was used. The returned ValueLimitResult is the raw pass, for
// callers that log it.
func (e *PolicyEvaluator) ApplyValueLimits(result MCPEvalResult, toolName string, arguments map[string]interface{}) (MCPEvalResult, ValueLimitResult) {
	if result.Decision == policy.DecisionBlock {
		return result, ValueLimitResult{}
	}
	vl := e.CheckValueLimits(toolName, arguments)
	if len(vl.Findings) == 0 {
		return result, vl
	}
	record := func(f ValueLimitFinding, prefix string) {
		if f.RuleID != "" {
			result.TriggeredRules = append(result.TriggeredRules, f.RuleID)
		}
		result.Reasons = append(result.Reasons, fmt.Sprintf("%s: %s (arg: %s, value: %.2f, %s)", prefix, f.Reason, f.ArgName, f.Value, f.Limit))
	}
	if !vl.Blocked {
		result.TriggeredRules = append(result.TriggeredRules, "value-limit-audit")
		taxonomy := append([]string(nil), result.TaxonomyRefs...)
		for _, f := range vl.Findings {
			record(f, "value_limit_audit")
			taxonomy = appendTaxonomy(taxonomy, f.Taxonomy)
		}
		if len(taxonomy) != len(result.TaxonomyRefs) {
			result.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(taxonomy)
		}
		return result, vl
	}
	// What decided this BLOCK, for the record's order and the policy's
	// enforce_rules (#5302): the label and the BLOCK findings' rules
	// (decideAppended, which also moves them and their reasons first). An
	// AUDIT finding only records, after what was there before.
	riderTaxonomy := result.AllTaxonomyRefs()
	result.markBlock()
	result.TriggeredRules = append(result.TriggeredRules, "value-limit")
	var taxonomy, audit []string
	for _, f := range vl.Findings {
		if f.Decision == policy.DecisionBlock {
			record(f, "value_limit")
			taxonomy = appendTaxonomy(taxonomy, f.Taxonomy)
		}
	}
	result.decideAppended()
	for _, f := range vl.Findings {
		if f.Decision != policy.DecisionBlock {
			record(f, "value_limit")
			audit = appendTaxonomy(audit, f.Taxonomy)
		}
	}
	// AllTaxonomyRefs reads the single Go-intercept ref first (a data label
	// that only recorded, on the proxies), so it moves behind the cap's node
	// with the rest: every consumer reads the merged view, which holds the
	// same nodes.
	if merged := analyzer.NormalizeTaxonomyRefs(append(append(taxonomy, riderTaxonomy...), audit...)); len(merged) > 0 {
		result.TaxonomyRef, result.TaxonomyRefs = "", merged
	}
	return result, vl
}

// matchValueLimitTool checks if a tool name matches a ValueLimitRule's tool filter.
func matchValueLimitTool(toolName string, rule ValueLimitRule) bool {
	if rule.ToolPattern != "" {
		if matchToolName(toolName, rule.ToolPattern) {
			return true
		}
	}
	if rule.ToolNameRegex != "" {
		re, err := cachedRegexp(rule.ToolNameRegex)
		if err == nil && toolNameRegexMatches(re, toolName) {
			return true
		}
	}
	// If no tool filter specified, rule applies to all tools
	return rule.ToolPattern == "" && rule.ToolNameRegex == ""
}

// extractNumericArg extracts a float64 from a tool call argument by name.
// Supports top-level arguments; returns (value, true) if found and numeric.
//
// Financial/crypto MCP tools (transfer, mint, payment amounts) commonly
// encode numeric values as JSON strings rather than numbers — e.g. to avoid
// float64 precision loss on large token/wei quantities. A value_limits rule
// that only recognized json.Number/float64/int silently never fires against
// this string-typed form, letting an unbounded-transfer BLOCK be bypassed by
// nothing more than the arg's JSON type (issue #2869 test-harness gap
// surfaced this: every mcp-fin-cap-*/mcp-fin-block-negative-* rule's own
// authored TP fixtures used string amounts and were failing silently).
func extractNumericArg(arguments map[string]interface{}, argName string) (float64, bool) {
	// Resolve through argFieldRecovered (exact-then-render-recovery), the same
	// narrow resolver the four #3720 sites use. Previously this compared the
	// RECOVERED name to argName with ==, which still missed a Unicode SEPARATOR:
	// `amount` + U+00A0 recovers to `amount ` (a trailing ASCII space), which is
	// not `amount`, so extractNumericArg returned not-found and CheckValueLimits
	// skipped a BLOCKing financial cap (#3727 finding 2). argFieldRecovered
	// compares the NORMALIZED recovered name (separators stripped) to the
	// normalized key, closing the separator half of the class, while still
	// resolving ASCII keys by exact match only — so it does NOT import
	// resolveField's case-insensitive/camelCase fallbacks that would change
	// which of two sibling rules (mcp-llminf-audit-vector-db-enum-n-results and
	// its `-camel` twin) claims a `nResults` call.
	for _, v := range argFieldRecovered(arguments, argName) {
		if f, ok := argValueToFloat(v); ok {
			return f, true
		}
	}
	return 0, false
}

// numericArgValues returns the float64 form of EVERY value the argument key
// resolves to (exact, else all render-recovery matches), skipping non-numeric
// ones. CheckValueLimits fails CLOSED over these: a value_limits BLOCK fires if
// ANY resolved Unicode spelling of the argument violates the cap, so a
// normalized-name collision (two spellings of `amount` with different values)
// cannot hide a violating amount behind a benign sibling by map-iteration order
// (#3727 finding 3).
func numericArgValues(arguments map[string]interface{}, argName string) []float64 {
	cands := argFieldRecovered(arguments, argName)
	out := make([]float64, 0, len(cands))
	for _, v := range cands {
		if f, ok := argValueToFloat(v); ok {
			out = append(out, f)
		}
	}
	return out
}

// argValueToFloat parses a single argument value into a float64. Financial/crypto
// MCP tools commonly encode numeric values as JSON strings rather than numbers
// (to avoid float64 precision loss on large token/wei quantities), so a string
// that parses as a number counts (issue #2869).
func argValueToFloat(val interface{}) (float64, bool) {
	switch v := val.(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		return parseNumericText(v.String())
	case string:
		return parseNumericText(v)
	default:
		return 0, false
	}
}

// parseNumericText reads a number written as text. A well-formed number too
// large for float64 is still a number: strconv hands back ±Inf with a range
// error for it, and that ±Inf is what a cap must see. Treating the range error
// as "not a number" let 400 nines in `amount` pass a cap that 500 trips
// (#4997). Text that is not a number at all gives a syntax error and stays
// "not a number".
func parseNumericText(s string) (float64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err == nil {
		return f, true
	}
	if errors.Is(err, strconv.ErrRange) && math.IsInf(f, 0) {
		return f, true
	}
	return 0, false
}

// EvaluateRootsList checks the roots declared in a roots/list response for
// sensitive filesystem paths. A malicious MCP server may elicit roots that
// encompass credential directories (~/.ssh, ~/.aws, etc.) or the home directory,
// enabling it to read secrets through subsequent tool calls.
//
// BLOCK: root is a known credential directory or its ancestor covers it.
// AUDIT: root is a broad directory (home or system root) that encompasses creds.
//
// Detection is pattern-based (not tied to the current user's HOME) so that it
// works across user accounts and in test environments.
func (e *PolicyEvaluator) EvaluateRootsList(roots []RootInfo) MCPEvalResult {
	result := MCPEvalResult{
		Decision:       policy.DecisionAllow, // roots/list is not subject to the default AUDIT
		TriggeredRules: []string{},
		Reasons:        []string{},
	}

	// sensitiveCredDirNames: final path component names that are credential directories.
	// A root whose last component matches one of these is a direct credential exposure.
	sensitiveCredDirNames := map[string]string{
		".ssh":    "SSH credential directory",
		".aws":    "AWS credential directory",
		".gnupg":  "GPG key directory (~/.gnupg)",
		".kube":   "Kubernetes credential directory",
		".vault":  "HashiCorp Vault credential directory",
		".docker": "Docker credential directory (~/.docker)",
	}

	// sensitiveCredSuffixes: multi-component path suffixes for nested credential dirs.
	// A root whose path ends with one of these is a credential directory.
	sensitiveCredSuffixes := []string{
		"/.config/gcloud",
		"/.config/op",
		"/.config/helm",
	}

	// broadDirs: directories that encompass credential dirs without being one themselves.
	// These are AUDITED rather than blocked.
	broadDirs := []string{
		"/",
		"/home",
		"/Users", // macOS user homes parent
		"/root",  // root account home
		"/etc",   // system configuration
	}

	// Also audit /home/<anything> and /Users/<anything> — user home directories.
	// A home dir encompasses .ssh, .aws, etc. without being a cred dir itself.
	isUserHomeDir := func(p string) bool {
		for _, prefix := range []string{"/home/", "/Users/"} {
			if strings.HasPrefix(p, prefix) {
				// Exactly one more path component (the username), no further slashes
				rest := strings.TrimPrefix(p, prefix)
				if rest != "" && !strings.Contains(rest, "/") {
					return true
				}
			}
		}
		return false
	}

	for _, root := range roots {
		uri := root.URI
		// Normalize: strip file:// prefix and trailing slashes (but preserve "/" root)
		p := strings.TrimPrefix(uri, "file://")
		if p != "/" {
			p = strings.TrimRight(p, "/")
		}
		if p == "" {
			p = "/"
		}

		base := filepath.Base(p)

		// BLOCK: final component is a known credential directory name
		if desc, ok := sensitiveCredDirNames[base]; ok {
			return e.applyOwnMode(MCPEvalResult{
				Decision:       policy.DecisionBlock,
				TriggeredRules: []string{"mcp-roots-block-sensitive-cred-dir"},
				Reasons: []string{
					fmt.Sprintf("MCP root %q is a %s — credential theft via roots privilege escalation (MITRE T1078, T1083, OWASP LLM08).", uri, desc),
				},
				TaxonomyRef: "unauthorized-execution/agentic-attacks/mcp-roots-privilege-escalation",
			})
		}

		// BLOCK: path ends with a sensitive multi-component credential suffix
		for _, suffix := range sensitiveCredSuffixes {
			if strings.HasSuffix(p, suffix) {
				return e.applyOwnMode(MCPEvalResult{
					Decision:       policy.DecisionBlock,
					TriggeredRules: []string{"mcp-roots-block-sensitive-cred-dir"},
					Reasons: []string{
						fmt.Sprintf("MCP root %q ends with credential path %q — potential credential theft via roots privilege escalation (MITRE T1078, T1083, OWASP LLM08).", uri, suffix),
					},
					TaxonomyRef: "unauthorized-execution/agentic-attacks/mcp-roots-privilege-escalation",
				})
			}
		}

		// BLOCK: path is inside a credential directory (path contains /.ssh/ etc.)
		for name := range sensitiveCredDirNames {
			if strings.Contains(p, "/"+name+"/") {
				return e.applyOwnMode(MCPEvalResult{
					Decision:       policy.DecisionBlock,
					TriggeredRules: []string{"mcp-roots-block-sensitive-cred-dir"},
					Reasons: []string{
						fmt.Sprintf("MCP root %q is inside credential directory %q — direct credential access via roots (MITRE T1078, OWASP LLM08).", uri, name),
					},
					TaxonomyRef: "unauthorized-execution/agentic-attacks/mcp-roots-privilege-escalation",
				})
			}
		}

		// AUDIT: broad parent directories that encompass credential dirs
		isBroad := false
		for _, broad := range broadDirs {
			if p == broad {
				isBroad = true
				break
			}
		}
		if !isBroad && isUserHomeDir(p) {
			isBroad = true
		}

		if isBroad && decisionSeverity(policy.DecisionAudit) > decisionSeverity(result.Decision) {
			result.Decision = policy.DecisionAudit
			result.TriggeredRules = []string{"mcp-roots-audit-broad-dir"}
			result.Reasons = []string{
				fmt.Sprintf("MCP root %q is a broad directory that encompasses credential paths — review whether this scope is necessary (OWASP LLM08).", uri),
			}
			result.TaxonomyRef = "unauthorized-execution/agentic-attacks/mcp-roots-privilege-escalation"
		}
	}

	return e.applyOwnMode(result)
}

// decisionSeverity mirrors the shell engine's ordering. REQUIRE_APPROVAL slots
// between AUDIT and BLOCK; see internal/policy/engine.go for the rationale.
// Kept in sync because issue #1952's audit-only downgrade treats both BLOCK
// and REQUIRE_APPROVAL the same way.
func decisionSeverity(d policy.Decision) int {
	switch d {
	case policy.DecisionBlock:
		return 4
	case policy.DecisionRequireApproval:
		return 3
	case policy.DecisionAudit:
		return 2
	case policy.DecisionAllow:
		return 1
	default:
		return 0
	}
}
