package mcp

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/AI-AgentLens/agentshield/internal/placeholder"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// MCPStructuralMatch defines a structural match on MCP tool calls.
// Unlike regex matching, structural matching operates on the tool name
// and individual argument fields with typed predicates.
type MCPStructuralMatch struct {
	// Tool name predicates (case-insensitive matching)
	ToolNameAny   []string `yaml:"tool_name_any,omitempty"`   // any of these tool names (exact or glob)
	ToolNameRegex string   `yaml:"tool_name_regex,omitempty"` // regex on tool name

	// ExcludeWhen carves this rule out only when a CONJUNCTION of conditions
	// holds — every condition it specifies must match for the rule to be
	// skipped. It is the path-aware sibling of semantic.go's
	// MCPSemanticMatch.ToolNameRegexExclude (#2912), and the shape it exists to
	// AVOID is a tool-name-only exclude on a broad-path rule.
	//
	// #3735 first shipped exactly that tool-name-only exclude on
	// mcp-struct-block-credential-path-access, a `.*` rule matching ~65
	// credential-path patterns. Review found it FAIL-OPEN: the catch-all's
	// `\.pypirc$` also matches `release.pypirc`, and its unanchored
	// `\.gradle/gradle\.properties` also matches `.bak`/`~` backups — variants
	// the dedicated read rules (`**/.pypirc`, `**/.gradle/gradle.properties`
	// globs) do NOT cover. A bare tool-name exclude removed the catch-all's
	// unconditional BLOCK on those variants for the six read tool names,
	// dropping a credential-file read to AUDIT with no rule on a COMMUNITY
	// pack. That is worse than the double-fire it was closing.
	//
	// The conjunction fixes it: exclude only when the tool name matches AND the
	// path is one the dedicated rule actually owns. Every other path the
	// catch-all matches — the variants included — keeps its unconditional
	// fallback. See #3735 and the regression table in that PR.
	//
	// Tool name is matched on the WIRE form, never the render-evasion recovered
	// form: recovering a confusable here would WIDEN the carve-out and switch
	// the rule OFF (.claude/agent-notes/mcp-scanners.md, "Only POSITIVE predicates get the
	// recovered form"). An empty clause never excludes.
	ExcludeWhen *StructuralExcludeClause `yaml:"exclude_when,omitempty"`

	// ExcludeWhenHarnessTool is exclude_when for the harness's own built-in
	// tools only (#5324). The rule is skipped when the clause matches exactly
	// as exclude_when's would AND the calling surface says the call is the
	// harness's own tool (PolicyEvaluator.EvaluateHarnessToolCall). Only the
	// Claude Code hook and mcp-eval, which predicts it, say so, and only for a
	// name the harness sent without the mcp__ prefix. The proxies, shield-server
	// and the hook's bare reading of mcp__<server>__<tool> never do: there a
	// name is an MCP server's tool, whatever it is.
	//
	// A sibling key, not a field of exclude_when, because of older binaries.
	// A premium pack reaches binaries that predate this key, and they drop
	// keys they do not know. Dropped, this key leaves no exclusion, so they
	// decide as before. A dropped field inside exclude_when would have left
	// the tool-name part behind as an exclusion on every surface, which is the
	// design #5324's first fix was rejected for.
	ExcludeWhenHarnessTool *StructuralExcludeClause `yaml:"exclude_when_harness_tool,omitempty"`

	// Argument field predicates — keyed by argument name (supports dot notation for nesting)
	ArgsMatch map[string]ArgFieldMatch `yaml:"args_match,omitempty"`

	// Exclusion predicates — if any specified field matches, the rule does NOT fire.
	// If the field does not exist in the tool call, the exclusion is skipped (rule may still fire).
	// Used to carve out known-safe contexts, e.g. exclude writes to taxonomy/ documentation files
	// from content-pattern rules that detect K8s/Docker security misconfigs.
	ExcludeArgsMatch map[string]ArgFieldMatch `yaml:"exclude_args_match,omitempty"`

	// ArgumentValueRegexAny matches if ANY argument value anywhere in the call
	// (scanned recursively across every key, not just a named one) matches ANY
	// listed regex pattern. Structural-rule sibling of MCPMatch's identically
	// named field (issue #3576) — args_match is keyed by argument name, so it
	// has the same "only the names the author guessed" gap as
	// argument_regex_patterns. Both evaluation paths share the same
	// implementation (matchAnyArgumentValueRegex) so a rule authored either
	// way gets identical coverage.
	ArgumentValueRegexAny []string `yaml:"argument_value_regex_any,omitempty"`
}

// ArgFieldMatch defines match criteria for a single argument field.
type ArgFieldMatch struct {
	// String pattern matching on argument value (converted to string)
	PatternAny []string `yaml:"pattern_any,omitempty"` // any of these regex patterns match
	PatternAll []string `yaml:"pattern_all,omitempty"` // all patterns must match
	PatternNot []string `yaml:"pattern_not,omitempty"` // none of these patterns should match

	// PatternNotMatch excuses one match at a time (#4686). pattern_not is
	// content-wide: one excused literal anywhere in the value stops the field
	// for every other match in it, so a placeholder beside a real key hid the
	// key. A pattern_not_match pattern is run over the whole value, exactly
	// as pattern_not is, so ^, $ and \b mean what they mean there. A match of
	// a pattern_any or pattern_all pattern is excused when one of those
	// exclusion matches lies entirely inside it, and an excused match does
	// not count: pattern_any holds when some pattern_any pattern has a match
	// that is not excused, and pattern_all when every pattern_all pattern
	// has one. Matches are Go's leftmost-first, non-overlapping matches
	// (FindAllStringIndex), for the positive patterns and the exclusions
	// alike, so a match that begins inside an excused one is not seen (the
	// residual is pinned in structural_pattern_not_match_test.go).
	//
	// Moving a pattern from pattern_not to pattern_not_match can only raise
	// a decision: when the pattern matches nowhere in the value, nothing is
	// excused, which is the only case in which pattern_not let the field
	// hold.
	//
	// The down-level copy: a binary that predates this field ignores it.
	// A pattern listed in BOTH pattern_not and pattern_not_match is read
	// here per match only, and its pattern_not copy is what an older binary
	// applies, content-wide, as before. Every other pattern_not entry keeps
	// its content-wide meaning, and a field without pattern_not_match
	// decides exactly as it did.
	PatternNotMatch []string `yaml:"pattern_not_match,omitempty"`

	// PlaceholderCapture names a capture group of the pattern_any patterns
	// that holds a credential value's body (#4958). It never changes whether
	// the rule fires. It changes what a firing decides: a structural rule
	// that decides BLOCK or REQUIRE_APPROVAL decides AUDIT instead, under its
	// own id, when every pattern_any match that counts (not excused by
	// pattern_not_match) has a body that placeholder.Visible calls a visible
	// placeholder, judged against that group's own minimum length, or that is
	// a whole quoted value and one plain variable reference (#5562). One match
	// whose body is key material, or that the group does not take part in,
	// keeps the rule's decision. pattern_all is read as before.
	//
	// Read on structural_rules entries (evaluateArguments); a `rules:` entry's
	// match.structural ignores it and keeps its decision. A binary that
	// predates the field ignores it too, and BLOCKs as before: the capture
	// groups change no match.
	PlaceholderCapture string `yaml:"placeholder_capture,omitempty"`

	// Existence check
	Exists *bool `yaml:"exists,omitempty"` // argument field must/must not exist

	// Numeric comparison
	ValueGT *float64 `yaml:"value_gt,omitempty"` // value > threshold
	ValueLT *float64 `yaml:"value_lt,omitempty"` // value < threshold
}

// StructuralExcludeClause is a CONJUNCTION carve-out for MCPStructuralMatch.
// The rule is skipped only when EVERY condition the clause specifies matches —
// so an author cannot express a tool-name-only exclude on a broad-path rule and
// accidentally drop the paths a sibling rule does not cover (the #3735
// fail-open). An empty clause (no conditions) never excludes.
type StructuralExcludeClause struct {
	// ToolNameRegex: if set, the WIRE tool name must match this pattern for the
	// exclusion to apply. Deliberately the wire name, not the render-evasion
	// recovered form — recovering here would widen the carve-out and switch the
	// rule OFF on a confusable name (.claude/agent-notes/mcp-scanners.md, "Only POSITIVE
	// predicates get the recovered form").
	ToolNameRegex string `yaml:"tool_name_regex,omitempty"`

	// ArgsMatch: if set, EVERY named argument predicate must match (the same
	// resolution matchArgField uses for positive predicates). The path
	// predicate is what makes the exclusion path-aware — anchor it to exactly
	// what the sibling rule covers so variant paths keep the catch-all's
	// fallback.
	ArgsMatch map[string]ArgFieldMatch `yaml:"args_match,omitempty"`
}

// matches reports whether every condition in the clause holds. A clause with no
// conditions never matches, so it can never turn a rule into a no-op.
func (c *StructuralExcludeClause) matches(toolName string, arguments map[string]interface{}) bool {
	return c.matchesWith(toolName, arguments, nil)
}

// matchesWith is matches with evaluate's per-call regexMemo (nil: none).
func (c *StructuralExcludeClause) matchesWith(toolName string, arguments map[string]interface{}, memo *regexMemo) bool {
	hasCondition := false

	if c.ToolNameRegex != "" {
		hasCondition = true
		// A non-ASCII wire name never satisfies a carve-out: `(?i)` is a
		// Unicode fold, so U+017F/U+212A would reconstruct an excluded name the
		// POSITIVE matchers cannot match, switching this rule off with nothing
		// to take over (#3771). See asciiOnlyWireName.
		if !asciiOnlyWireName(toolName) {
			return false
		}
		re, err := cachedRegexp(c.ToolNameRegex)
		if err != nil || !re.MatchString(toolName) {
			return false
		}
	}

	if len(c.ArgsMatch) > 0 {
		hasCondition = true
		for fieldName, fieldMatch := range c.ArgsMatch {
			if !matchArgFieldKeys(arguments, fieldName, fieldMatch, false, memo) {
				return false
			}
		}
	}

	return hasCondition
}

// excusedAsHarnessTool reports whether m's exclude_when_harness_tool clause
// skips its rule for this call (#5324): the evaluating surface says the call
// is the harness's own built-in tool (harnessTool), and the clause matches as
// an exclude_when clause would. Same matcher, so the same guarantees: an empty
// clause never excuses, and a non-ASCII wire name never satisfies its
// tool_name_regex.
func excusedAsHarnessTool(m MCPStructuralMatch, harnessTool bool, toolName string, arguments map[string]interface{}, memo *regexMemo) bool {
	return harnessTool && m.ExcludeWhenHarnessTool != nil && m.ExcludeWhenHarnessTool.matchesWith(toolName, arguments, memo)
}

// MCPStructuralRule is a complete structural rule including decision metadata.
type MCPStructuralRule struct {
	ID       string `yaml:"id"`
	Taxonomy string `yaml:"taxonomy,omitempty"`
	// TaxonomyFrom says where a firing's receipt node comes from when it is
	// not Taxonomy. The only value is TaxonomyFromMatchedPath (#4665). Empty,
	// or any other value, records Taxonomy as before. Taxonomy stays the
	// rule's node for everything that reads the pack YAML (the SaaS index,
	// the coverage checks, the self-protection classifier). Only the receipt
	// of a firing changes, and never its decision.
	TaxonomyFrom string             `yaml:"taxonomy_from,omitempty"`
	Match        MCPStructuralMatch `yaml:"match"`
	Decision     policy.Decision    `yaml:"decision"`
	Reason       string             `yaml:"reason"`
	Confidence   float64            `yaml:"confidence,omitempty"`
	// AuditOnFileWrite makes a BLOCK or REQUIRE_APPROVAL rule decide AUDIT,
	// under its own id and node, on a file write (isFileWrite) when it is the
	// only thing restricting the call: no other rule blocks it and, for a
	// harness's own Write or Edit, an MCP write to its target is not blocked
	// by the path alone (#4933, file_write_audit.go). It never changes
	// whether the rule fires. A binary that predates the field ignores it and
	// keeps the rule's decision.
	AuditOnFileWrite bool `yaml:"audit_on_file_write,omitempty"`
	// Tests holds inline TP/TN test cases. Same shape as MCPRuleTest so the
	// rule_yaml_test runner can validate structural-rule packs as well as
	// flat-pattern rules. Without this field, YAML `tests:` blocks under a
	// structural rule are silently ignored — see FN-MCP-011 / issue #1155.
	Tests *MCPRuleTest `yaml:"tests,omitempty"`
}

// matchStructuralRule checks if a tool call matches a structural rule.
func matchStructuralRule(toolName string, arguments map[string]interface{}, rule MCPStructuralRule) bool {
	m := rule.Match
	return matchStructural(toolName, arguments, m)
}

// TaxonomyFromMatchedPath makes a structural rule's receipt node come from
// the argument value it matched, through the protected-path taxonomy table
// (policy.MatchedPathTaxonomyRef), rather than from its one static Taxonomy
// (#4665). It is for catch-alls that match many credential families under
// one rule. The premium alternative-argument-key rules match about 60 path
// families and attested ssh-private-key-read on every one of them, so to an
// auditor a read of ~/.pypirc or of the gcloud config looked like an SSH
// key read. The rule fires, or does not, exactly as before.
const TaxonomyFromMatchedPath = "matched_path"

// structuralRuleTaxonomy is the taxonomy a firing of rule records. For a rule
// with taxonomy_from: matched_path, that is the node of each argument value
// its args_match pattern predicates matched, once each, sorted: the resolvers
// that read nested values walk Go maps, so the match order varies run to run
// while the set does not (#4683 item 3). When no
// such value can be named (an existence-only match, say) it keeps the static
// Taxonomy, so the refinement can only replace a node, never drop one.
func structuralRuleTaxonomy(rule MCPStructuralRule, arguments map[string]interface{}) []string {
	if rule.TaxonomyFrom != TaxonomyFromMatchedPath {
		return firstTaxonomy(rule.Taxonomy)
	}
	var refs []string
	for _, v := range matchedArgValues(arguments, rule.Match.ArgsMatch) {
		if ref := policy.MatchedPathTaxonomyRef(v); !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 {
		return firstTaxonomy(rule.Taxonomy)
	}
	sort.Strings(refs)
	return refs
}

// matchedArgValues are the argument values that satisfied an args_match
// pattern predicate, in field-name order, using the resolution and the
// per-value test matchArgField uses. A field with no positive pattern
// (exists, value_gt/value_lt, or pattern_not alone) names no matched value.
func matchedArgValues(arguments map[string]interface{}, argsMatch map[string]ArgFieldMatch) []string {
	names := make([]string, 0, len(argsMatch))
	for name := range argsMatch {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []string
	for _, name := range names {
		fm := argsMatch[name]
		if len(fm.PatternAny) == 0 && len(fm.PatternAll) == 0 {
			continue
		}
		values, _ := resolveFieldValues(arguments, name)
		for _, v := range values {
			if matchArgPatterns(v, fm) {
				out = append(out, v)
			}
		}
	}
	return out
}

// matchStructural checks if a tool call matches a structural match definition.
func matchStructural(toolName string, arguments map[string]interface{}, m MCPStructuralMatch) bool {
	return matchStructuralWith(toolName, arguments, m, nil)
}

// matchStructuralWith is matchStructural with evaluate's per-call regexMemo
// (nil: none). The memo changes no result; see regexMemo.
func matchStructuralWith(toolName string, arguments map[string]interface{}, m MCPStructuralMatch, memo *regexMemo) bool {
	return matchStructuralKeys(toolName, arguments, m, false, memo)
}

// hasPlaceholderCapture reports whether any args_match field of m names a
// placeholder_capture group (#4958).
func hasPlaceholderCapture(m MCPStructuralMatch) bool {
	for _, fm := range m.ArgsMatch {
		if fm.PlaceholderCapture != "" {
			return true
		}
	}
	return false
}

// placeholderReasonSuffix is appended to a rule's reason when its BLOCK is
// lowered to AUDIT because every value it matched is a visible placeholder or
// a plain variable reference.
const placeholderReasonSuffix = " [AUDIT, not BLOCK: every credential-shaped value matched is visibly a placeholder (#4958) or a plain variable reference (#5562)]"

// structuralRuleVerdict is the decision and reason of a structural rule that
// fired (matchStructuralRule): its own, unless it names a placeholder_capture
// group, restricts, and does not also fire when placeholder matches are left
// out, in which case AUDIT (#4958).
func structuralRuleVerdict(toolName string, arguments map[string]interface{}, rule MCPStructuralRule, memo *regexMemo) (policy.Decision, string) {
	if (rule.Decision != policy.DecisionBlock && rule.Decision != policy.DecisionRequireApproval) || !hasPlaceholderCapture(rule.Match) {
		return rule.Decision, rule.Reason
	}
	if matchStructuralKeys(toolName, arguments, rule.Match, true, memo) {
		return rule.Decision, rule.Reason
	}
	return policy.DecisionAudit, rule.Reason + placeholderReasonSuffix
}

// matchStructuralKeys is matchStructural. With keyMaterialOnly set, a
// pattern_any match of a field naming a placeholder_capture group counts only
// when its body is key material; the exclusions read as without it.
func matchStructuralKeys(toolName string, arguments map[string]interface{}, m MCPStructuralMatch, keyMaterialOnly bool, memo *regexMemo) bool {
	// exclude_when: conjunction carve-out checked first — if EVERY condition
	// (tool name AND the path/arg predicates) holds, this rule never fires,
	// regardless of the positive predicates below. Path-aware by construction:
	// a variant path the sibling rule does not cover fails the ArgsMatch and so
	// keeps this rule's fallback. Tool name matched on the WIRE form.
	if m.ExcludeWhen != nil && m.ExcludeWhen.matchesWith(toolName, arguments, memo) {
		return false
	}

	// Tool name matching (case-insensitive)
	nameMatched := false
	nameSpecified := false
	lowerToolName := strings.ToLower(toolName)

	if len(m.ToolNameAny) > 0 {
		nameSpecified = true
		for _, pattern := range m.ToolNameAny {
			if matchToolNameCaseInsensitive(lowerToolName, strings.ToLower(pattern)) {
				nameMatched = true
				break
			}
		}
	}

	if m.ToolNameRegex != "" {
		nameSpecified = true
		re, err := regexp.Compile("(?i)" + m.ToolNameRegex)
		if err == nil && toolNameRegexMatches(re, toolName) {
			nameMatched = true
		}
	}

	if nameSpecified && !nameMatched {
		return false
	}

	// HTTP-method inference (issue #1152 fix).
	//
	// Many MCP HTTP tools encode the method in the tool name (http_post,
	// http_put, http_delete, http_patch, post_request, put_request, ...).
	// When such a tool is called, callers do NOT pass a separate `method`
	// argument — the method is implicit in the tool name. Rules that require
	// both a URL match AND an `args_match.method` filter would silently
	// fail-negative on these typed tools, because matchArgField returns
	// false when a required field is missing.
	//
	// To close this attacker bypass, synthesize a `method` argument from
	// the tool name when: (a) the rule has a method filter, (b) the call
	// does not already carry a method, and (c) the tool name encodes a
	// recognizable HTTP method. This is a read-only synthesis — the
	// caller's arguments map is not mutated.
	if _, hasMethodRule := m.ArgsMatch["method"]; hasMethodRule {
		// argmaplookup:allow presence probe, not a resolution — resolving a
		// respelled `method<NBSP>` here would suppress the synthesis below and
		// let an attacker's own value win over the method the TOOL NAME
		// implies (http_post + `method<NBSP>: "GET"` would stop matching a
		// POST rule). The raw index is the fail-safe direction; the value that
		// is finally compared still goes through matchArgField/resolveField.
		if _, hasMethodArg := arguments["method"]; !hasMethodArg {
			if inferred := inferMethodFromToolName(toolName); inferred != "" {
				newArgs := make(map[string]interface{}, len(arguments)+1)
				for k, v := range arguments {
					newArgs[k] = v
				}
				newArgs["method"] = inferred
				arguments = newArgs
			}
		}
	}

	// Exclusion predicates — if the field exists and matches, the rule does NOT fire.
	// Non-existent fields are skipped (exclusion only applies when the field is present).
	// An exclude keyed on `path` also reads the call's file_path (#4747); the
	// positive args_match below does not.
	for fieldName, fieldMatch := range m.ExcludeArgsMatch {
		if excludeArgFieldMatchesWith(arguments, fieldName, fieldMatch, memo) {
			return false
		}
	}

	// Argument field matching — all specified fields must match
	if len(m.ArgsMatch) > 0 {
		for fieldName, fieldMatch := range m.ArgsMatch {
			if !matchArgFieldKeys(arguments, fieldName, fieldMatch, keyMaterialOnly, memo) {
				return false
			}
		}
	}

	// Any-argument-value regex matching — see MCPMatch.ArgumentValueRegexAny
	// doc comment (issue #3576). Shared implementation with matchRule so both
	// evaluation paths give identical coverage.
	if len(m.ArgumentValueRegexAny) > 0 {
		if !matchAnyArgumentValueRegex(arguments, m.ArgumentValueRegexAny, memo) {
			return false
		}
	}

	// Must have specified at least one predicate
	return nameSpecified || len(m.ArgsMatch) > 0 || len(m.ArgumentValueRegexAny) > 0
}

// inferMethodFromToolName returns the HTTP method encoded in a tool name,
// or empty if the tool name does not encode a recognizable method. The
// tool name is split on underscores, hyphens, and dots, and each word is
// checked against the set of HTTP methods. This catches conventions like
// http_post, http_delete, post_request, put-request, do.patch, etc.
//
// Generic tool names (http_request, network_request, fetch_url, make_request,
// send_request, api_request) return empty — for those, callers must pass
// an explicit `method` argument and the rule's method filter applies as
// configured.
func inferMethodFromToolName(toolName string) string {
	lower := strings.ToLower(toolName)
	parts := strings.FieldsFunc(lower, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	for _, part := range parts {
		switch part {
		case "post":
			return "POST"
		case "put":
			return "PUT"
		case "delete":
			return "DELETE"
		case "patch":
			return "PATCH"
		case "get":
			return "GET"
		case "head":
			return "HEAD"
		case "options":
			return "OPTIONS"
		}
	}
	return ""
}

// matchToolNameCaseInsensitive matches a lowercase tool name against a lowercase pattern.
// Supports exact match and glob matching (*, ?).
func matchToolNameCaseInsensitive(lowerName, lowerPattern string) bool {
	if strings.ContainsAny(lowerPattern, "*?") {
		if globMatchSimple(lowerName, lowerPattern) {
			return true
		}
		// Naming-convention fallback (issue #3443): see normalizeSeparators.
		return globMatchSimple(normalizeSeparators(lowerName), normalizeSeparators(lowerPattern))
	}
	if lowerName == lowerPattern {
		return true
	}
	return normalizeSeparators(lowerName) == normalizeSeparators(lowerPattern)
}

// globMatchSimple implements basic glob matching for tool names.
// Supports * (match any sequence) and ? (match one character).
func globMatchSimple(s, pattern string) bool {
	return globMatchRec(s, pattern, 0, 0)
}

func globMatchRec(s, p string, si, pi int) bool {
	for pi < len(p) {
		if p[pi] == '*' {
			pi++
			// * matches zero or more characters
			for si <= len(s) {
				if globMatchRec(s, p, si, pi) {
					return true
				}
				si++
			}
			return false
		}
		if si >= len(s) {
			return false
		}
		if p[pi] == '?' || p[pi] == s[si] {
			si++
			pi++
		} else {
			return false
		}
	}
	return si == len(s)
}

// filePathArgName is normalizeFieldName's form of file_path, the argument
// Claude Code's Write, Edit and MultiEdit name the file they write with
// (#4747). The same folding resolveField applies makes filepath, filePath
// and file-path this one name too.
const filePathArgName = "filepath"

// excludeArgFieldMatches reports whether one exclude_args_match field holds.
//
// For every field but `path` it is matchArgField, as before. An exclude keyed
// on `path` names the file the call acts on, and the harnesses do not agree
// on that argument's name: Claude Code's Write, Edit and MultiEdit send
// file_path, while Copilot CLI (create, edit, view, and Read and Write in its
// Claude-compatible format) and the reference MCP filesystem server send
// path. So on Claude Code's hook such an exclude never saw the file and never
// applied (#4747). It now also reads every top-level argument named
// file_path (in any spelling that folds to it), and holds only when each of
// them, and `path` when the call has one, is a location the exclude excuses.
//
// Each of them, not the first one present. An exclude lowers a decision, so
// an argument the tool does not write to must not be able to satisfy it. A
// call that carries both names cannot pass with whichever one is the decoy,
// in either order: the target Claude Code writes (file_path) and the one
// Copilot writes (path) must both be excused. That is stricter than main on
// a call carrying both names, where main read path alone, and it is exactly
// matchArgField on a call with no file_path, so a call without one decides
// as main.
//
// A file_path is read as written, as path.Clean leaves it, and with its
// backslashes turned to slashes and then cleaned, and must pass all three:
// an unanchored `.*/docs/.*` exclude matches
// `/etc/kubernetes/docs/../manifests/admin.yaml`, which names a file outside
// docs, and path.Clean alone is POSIX-only while every exclude pattern also
// treats `\` as a separator, so `\repo\docs\..\deploy\x.yaml` climbed out
// the same way (#4927 pass 1). A file_path that is not a string never
// passes. Every value main's resolution finds for file_path (nested in an
// envelope, in a batch's items, the plural file_paths) must be excused too,
// as for path, so a second, nested target cannot hide behind an excused
// top-level one. The alias is only
// file_path: `file` and `filename` (the other names #3225 copied its exclude
// under) are not what any harness the repo documents writes through, and a
// basename beside a directory argument would pass an extension exclude like
// `.*\.md$` wherever the directory points.
func excludeArgFieldMatches(arguments map[string]interface{}, fieldName string, fm ArgFieldMatch) bool {
	return excludeArgFieldMatchesWith(arguments, fieldName, fm, nil)
}

// excludeArgFieldMatchesWith is excludeArgFieldMatches with evaluate's
// per-call regexMemo (nil: none).
func excludeArgFieldMatchesWith(arguments map[string]interface{}, fieldName string, fm ArgFieldMatch, memo *regexMemo) bool {
	if normalizeFieldName(fieldName) != "path" {
		return matchArgFieldKeys(arguments, fieldName, fm, false, memo)
	}
	var filePaths []interface{}
	for k, v := range arguments {
		if fieldNameIs(k, filePathArgName) {
			filePaths = append(filePaths, v)
		}
	}
	if len(filePaths) == 0 {
		return matchArgFieldKeys(arguments, fieldName, fm, false, memo)
	}
	if _, hasPath := resolveFieldValues(arguments, fieldName); hasPath && !matchArgFieldKeys(arguments, fieldName, fm, false, memo) {
		return false
	}
	for _, v := range filePaths {
		s, ok := v.(string)
		if !ok || !filePathExcused(s, fm, memo) {
			return false
		}
	}
	nested, _ := resolveFieldValues(arguments, "file_path")
	for _, s := range nested {
		if !filePathExcused(s, fm, memo) {
			return false
		}
	}
	return true
}

// filePathExcused reports whether fm excuses the file_path s on every
// reading excludeArgFieldMatches requires.
func filePathExcused(s string, fm ArgFieldMatch, memo *regexMemo) bool {
	for _, reading := range []string{s, path.Clean(s), path.Clean(strings.ReplaceAll(s, `\`, "/"))} {
		if !matchResolvedArgKeys(reading, []string{reading}, true, fm, false, memo) {
			return false
		}
	}
	return true
}

// matchArgField checks if an argument field matches the given criteria.
// Supports dot notation for nested fields (e.g., "config.path").
func matchArgField(arguments map[string]interface{}, fieldName string, fm ArgFieldMatch) bool {
	return matchArgFieldKeys(arguments, fieldName, fm, false, nil)
}

// matchArgFieldKeys is matchArgField; keyMaterialOnly as in matchStructuralKeys.
func matchArgFieldKeys(arguments map[string]interface{}, fieldName string, fm ArgFieldMatch, keyMaterialOnly bool, memo *regexMemo) bool {
	val, exists := resolveField(arguments, fieldName)
	values, valuesExist := resolveFieldValues(arguments, fieldName)
	return matchResolvedArgKeys(val, values, exists || valuesExist, fm, keyMaterialOnly, memo)
}

// matchResolvedArg is matchArgField's predicate step on an argument already
// resolved: val is the single value resolveField found (numeric predicates
// read it), values every candidate string the pattern predicates read, and
// exists whether either lookup found the field.
func matchResolvedArg(val interface{}, values []string, exists bool, fm ArgFieldMatch) bool {
	return matchResolvedArgKeys(val, values, exists, fm, false, nil)
}

// matchResolvedArgKeys is matchResolvedArg; keyMaterialOnly as in
// matchStructuralKeys.
func matchResolvedArgKeys(val interface{}, values []string, exists bool, fm ArgFieldMatch, keyMaterialOnly bool, memo *regexMemo) bool {
	// Existence check
	if fm.Exists != nil {
		if *fm.Exists && !exists {
			return false
		}
		if !*fm.Exists && exists {
			return false
		}
		// If only existence was checked (no pattern/numeric), return true
		if len(fm.PatternAny) == 0 && len(fm.PatternAll) == 0 && len(fm.PatternNot) == 0 && fm.ValueGT == nil && fm.ValueLT == nil {
			return true
		}
	}

	if !exists {
		// Field doesn't exist — can't match patterns or numeric checks
		return false
	}

	// Numeric comparisons apply to the single resolved value — a batched
	// numeric argument isn't part of the batch-argument threat model this
	// function's array/plural handling targets (see resolveFieldValues).
	if fm.ValueGT != nil || fm.ValueLT != nil {
		numVal, ok := extractNumericVal(val)
		if !ok {
			return false
		}
		if fm.ValueGT != nil && numVal <= *fm.ValueGT {
			return false
		}
		if fm.ValueLT != nil && numVal >= *fm.ValueLT {
			return false
		}
	}

	if len(fm.PatternAny) == 0 && len(fm.PatternAll) == 0 && len(fm.PatternNot) == 0 {
		return true
	}

	// Pattern predicates: a batch/bulk tool call bundles several targets under
	// one argument (see resolveFieldValues) — the rule fires if ANY one of
	// them, individually, satisfies every specified pattern predicate.
	for _, valStr := range values {
		if matchArgPatternsKeys(valStr, fm, keyMaterialOnly, memo) {
			return true
		}
	}
	return false
}

// matchArgPatterns evaluates PatternAny/PatternAll/PatternNot/PatternNotMatch
// against a single candidate string. See ArgFieldMatch.PatternNotMatch for
// how an excused match is decided; with no PatternNotMatch, excused is empty
// and every predicate below is main's.
func matchArgPatterns(valStr string, fm ArgFieldMatch) bool {
	return matchArgPatternsKeys(valStr, fm, false, nil)
}

// matchArgPatternsKeys is matchArgPatterns. With keyMaterialOnly set and a
// placeholder_capture group named, a pattern_any match counts only when its
// body is key material (ArgFieldMatch.PlaceholderCapture, #4958).
func matchArgPatternsKeys(valStr string, fm ArgFieldMatch, keyMaterialOnly bool, memo *regexMemo) bool {
	excused := excusedSpans(valStr, fm.PatternNotMatch, memo)
	keysOnly := keyMaterialOnly && fm.PlaceholderCapture != ""

	// PatternAny: at least one pattern must match
	if len(fm.PatternAny) > 0 {
		anyMatch := false
		for _, p := range fm.PatternAny {
			re, err := regexp.Compile(p)
			if err != nil {
				continue
			}
			if keysOnly {
				if hasKeyMaterialMatch(p, fm.PlaceholderCapture, valStr, excused, memo) {
					anyMatch = true
					break
				}
				continue
			}
			if hasCountingMatch(re, valStr, excused, memo) {
				anyMatch = true
				break
			}
		}
		if !anyMatch {
			return false
		}
	}

	// PatternAll: all patterns must match
	if len(fm.PatternAll) > 0 {
		for _, p := range fm.PatternAll {
			re, err := regexp.Compile(p)
			if err != nil || !hasCountingMatch(re, valStr, excused, memo) {
				return false
			}
		}
	}

	// PatternNot: none of these patterns should match. A pattern also listed
	// in PatternNotMatch was applied per match above; this copy is for
	// binaries that predate that field.
	if len(fm.PatternNot) > 0 {
		for _, p := range fm.PatternNot {
			if slices.Contains(fm.PatternNotMatch, p) {
				continue
			}
			re, err := regexp.Compile(p)
			if err == nil && memo.matchString(re, valStr) {
				return false
			}
		}
	}

	return true
}

// excusedSpans is every match of every pattern_not_match pattern in valStr,
// sorted by start. A pattern that does not compile excuses nothing, as a
// pattern_not that does not compile excludes nothing.
func excusedSpans(valStr string, patterns []string, memo *regexMemo) [][]int {
	var spans [][]int
	for _, p := range patterns {
		re, err := cachedRegexp(p)
		if err != nil {
			continue
		}
		spans = append(spans, memo.findAllStringIndex(re, valStr)...)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	return spans
}

// hasCountingMatch reports whether re has a match in valStr that no excused
// span lies inside. With nothing excused it is re.MatchString.
func hasCountingMatch(re *regexp.Regexp, valStr string, excused [][]int, memo *regexMemo) bool {
	if len(excused) == 0 {
		return memo.matchString(re, valStr)
	}
	for _, m := range memo.findAllStringIndex(re, valStr) {
		if !spanExcused(m[0], m[1], excused) {
			return true
		}
	}
	return false
}

// hasKeyMaterialMatch reports whether pattern has a match in valStr that is
// not excused (as hasCountingMatch) and whose `group` body is key material
// (placeholder.Capture.Classify). A pattern that does not define the group
// judges every counting match key material, as hasCountingMatch does.
func hasKeyMaterialMatch(pattern, group, valStr string, excused [][]int, memo *regexMemo) bool {
	c := cachedCapture(pattern, group)
	if c == nil {
		re, err := cachedRegexp(pattern)
		return err == nil && hasCountingMatch(re, valStr, excused, memo)
	}
	var skip func(start, end int) bool
	if len(excused) > 0 {
		skip = func(start, end int) bool { return spanExcused(start, end, excused) }
	}
	_, key := c.Classify(valStr, skip)
	return key
}

// captureCache holds one placeholder.Capture per (pattern, group): the group
// minimum lengths are a parse of the pattern, done once.
var captureCache sync.Map // map[string]*placeholder.Capture (nil entries included)

func cachedCapture(pattern, group string) *placeholder.Capture {
	key := pattern + "\x00" + group
	if v, ok := captureCache.Load(key); ok {
		return v.(*placeholder.Capture)
	}
	var c *placeholder.Capture
	if re, err := cachedRegexp(pattern); err == nil {
		c = placeholder.NewCapture(re, group)
	}
	actual, _ := captureCache.LoadOrStore(key, c)
	return actual.(*placeholder.Capture)
}

// spanExcused reports whether some excused span [a, b) lies inside [start, end).
func spanExcused(start, end int, excused [][]int) bool {
	i := sort.Search(len(excused), func(i int) bool { return excused[i][0] >= start })
	for ; i < len(excused) && excused[i][0] <= end; i++ {
		if excused[i][1] <= end {
			return true
		}
	}
	return false
}

// resolveField extracts a value from a map using dot notation.
// "path" returns arguments["path"].
// "config.path" returns arguments["config"]["path"] if config is a map.
func resolveField(arguments map[string]interface{}, fieldName string) (interface{}, bool) {
	if arguments == nil {
		return nil, false
	}

	parts := strings.Split(fieldName, ".")
	var current interface{} = arguments

	for _, part := range parts {
		switch m := current.(type) {
		case map[string]interface{}:
			val, ok := m[part]
			if !ok {
				// Two fallbacks, in one walk over the keys. A call may carry tens
				// of thousands of them, and every rule asks (#4784).
				//
				// Case-insensitive: some MCP tools mirror raw vendor SDK
				// parameter casing (e.g. boto3's Bucket/Key/Body) instead of the
				// lowercase/snake_case convention most rules are authored
				// against. Exact match stays the fast path and wins on
				// collision; this only fires when the exact key is absent.
				//
				// Naming convention (issue #3443): a rule field name is authored
				// against one MCP server's convention (branch_name) — a
				// camelCase server (branchName) is otherwise invisible even
				// though it is the same field. It counts only when no key
				// matches case-insensitively.
				normPart := normalizeFieldName(part)
				for k, v := range m {
					if strings.EqualFold(k, part) {
						val, ok = v, true
						break
					}
					if !ok && fieldNameIs(k, normPart) {
						val, ok = v, true
					}
				}
			}
			if !ok {
				return nil, false
			}
			current = val
		default:
			return nil, false
		}
	}

	return current, true
}

// valueToString converts an argument value to its string representation.
func valueToString(val interface{}) string {
	if val == nil {
		return ""
	}
	switch v := val.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}

// resolveFieldValues resolves fieldName to every string value a
// pattern-matching predicate should be checked against. Every existing
// path/URL-matching rule in the corpus is authored against a singular scalar
// field ("path", "url", "file") holding one string. A batch/bulk MCP tool
// exposes the identical operation over several targets at once under a
// plural array field instead ("paths", "urls", "files") — naively
// stringifying that array (Go's fmt.Sprintf("%v", ...) on a []interface{}
// produces "[/a /b]", which no anchored glob or exact-match regex written
// against a single path was ever meant to parse) silently drops every rule
// keyed on the singular name. Fixed once here rather than per-rule so it
// covers the whole corpus, mirroring how NormalizeExecName/normalizeTargetPath
// centralized the shell-side quote-splice fix (issue #2813) instead of
// patching each call site.
//
// Resolution order:
//  1. fieldName itself, if present. An array value expands to one string per
//     element PLUS the original whole-array stringification (Go's
//     fmt.Sprintf("%v", ...), the pre-fix behavior) as one extra candidate —
//     additive, never weakening, so a rule that was deliberately written
//     against the joined form (an aggregate property like "3+ recipients", or
//     a pattern spanning two elements of the same array, e.g. a flag and its
//     payload) keeps matching exactly as before, while a rule looking for one
//     bad element among several now also sees each element on its own. A
//     scalar wraps to a single-element slice.
//  2. fieldName+"s", if fieldName itself is absent AND the plural key holds
//     an array — the batch-argument case above. Only applies to undotted
//     (top-level) names; nested dot-notation paths are out of scope.
//  3. Any top-level argument whose value is an array of objects, regardless
//     of that container's key name — pulling fieldName out of each object
//     (issue #3156). Real batch tool schemas commonly wrap each item as a
//     request object under a container name that has no naming relationship
//     to the field itself: {"entries": [{"path": "...", "content": "..."}]},
//     {"operations": [{"path": "..."}]}. Forms 1 and 2 only look for the
//     plural of fieldName as the container's own name, so an unrelated
//     container name defeats them even though the sensitive value is present
//     one level down. Additive to 1/2, never replacing them.
//  4. Any top-level argument whose value is a single object (not wrapped in
//     an array), regardless of that container's key name — pulling
//     fieldName out of it (issue #3177). The singular sibling of form 3:
//     REST-style single-item tool schemas commonly wrap their arguments
//     under a request-envelope key with no naming relationship to the field
//     itself: {"request": {"path": "..."}}, {"input": {"path": "..."}},
//     {"body": {"path": "...", "content": "..."}}. Additive to 1-3, never
//     replacing them.
//  5. Any top-level argument whose value is a STRING that itself decodes as
//     JSON, holding fieldName either directly (a JSON object) or one level
//     inside each element of a JSON array (issue #3179). Forms 2-4 only
//     recurse into values the JSON-RPC decoder already produced as a native
//     Go map/array; a generic API-passthrough tool that accepts a raw JSON
//     body as a single string parameter ({"payload": "{\"path\": \"...\"}"})
//     defeats all of them even though the sensitive value is present, just
//     serialized rather than nested. One level of string-JSON unwrapping
//     only — the parsed value is not recursively re-run through forms 1-5.
//     Additive to 1-4, never replacing them.
//
// ok is false only when none of the five forms produced a value.
func resolveFieldValues(arguments map[string]interface{}, fieldName string) ([]string, bool) {
	var out []string
	found := false

	if val, ok := resolveField(arguments, fieldName); ok {
		out = append(out, flattenArgValue(val)...)
		found = true
	}

	if !strings.Contains(fieldName, ".") {
		// Plural argument key: a rule written against `path` must also see
		// `paths`, `file` must see `files`, and so on for every structural
		// rule — not just the credential-path ones.
		//
		// This deliberately does NOT require the plural value to be an array.
		// It used to, and that restriction was the whole of issue #3312: a
		// tool declaring `paths` as `string | string[]` and passed a single
		// string fell straight through, so Shield emitted AUDIT for a call
		// that read an SSH private key. An AUDIT record affirmatively attests
		// "no violation" for an action our own rules say to block, which
		// falsifies the attestation rather than merely missing a detection.
		//
		// #3312 reported the gap as "the plural key bypasses every
		// credential-path rule" and prescribed adding seven plural keys to
		// packs/premium/mcp/mcp-alt-path-arg-credential-access.yaml. Measured
		// against the deployed binary, that diagnosis was wrong in a way worth
		// recording: plural key + ARRAY already blocked here, via this very
		// fallback. The issue's repro used `mcp-eval --arg`, which stores
		// values as plain strings and never parses JSON, so `--arg
		// 'paths=["..."]'` tested a string that merely looked like an array.
		// Under `--json` the array case blocks and only the scalar case fails.
		//
		// Fixing it here rather than in the pack is what makes the fix
		// complete: the pack change would have added ~500 lines duplicating
		// one pattern list across seven keys, covered only those seven, and
		// helped no other structural rule. One line covers every singular key
		// any rule is written against, present and future.
		if val, ok := resolveField(arguments, fieldName+"s"); ok {
			out = append(out, flattenArgValue(val)...)
			found = true
		}

		if vals, ok := resolveNestedArrayObjectField(arguments, fieldName); ok {
			out = append(out, vals...)
			found = true
		}

		if vals, ok := resolveNestedObjectField(arguments, fieldName); ok {
			out = append(out, vals...)
			found = true
		}

		if vals, ok := resolveStringEncodedJSONField(arguments, fieldName); ok {
			out = append(out, vals...)
			found = true
		}
	}

	return out, found
}

// resolveNestedArrayObjectField scans every top-level argument whose value is
// an array of objects (map[string]interface{}) and collects fieldName from
// each object that carries it, one nesting level deep. See resolveFieldValues
// form 3 / issue #3156: a batch container key (items, entries, operations,
// requests, ...) carries no naming relationship to fieldName, so it is
// invisible to the exact-key and plural-key resolution above.
func resolveNestedArrayObjectField(arguments map[string]interface{}, fieldName string) ([]string, bool) {
	var out []string
	for _, v := range arguments {
		arr, isArr := v.([]interface{})
		if !isArr {
			continue
		}
		for _, item := range arr {
			obj, isObj := item.(map[string]interface{})
			if !isObj {
				continue
			}
			if val, ok := resolveField(obj, fieldName); ok {
				out = append(out, flattenArgValue(val)...)
			}
		}
	}
	return out, len(out) > 0
}

// resolveNestedObjectField scans every top-level argument whose value is a
// single object (map[string]interface{}, NOT wrapped in an array) and
// collects fieldName from it, one nesting level deep. Singular sibling of
// resolveNestedArrayObjectField (form 3 / #3156) for form 4 / issue #3177: a
// request-envelope container key (request, input, data, body, params) with
// no naming relationship to fieldName is invisible to the exact-key and
// plural-key resolution above, exactly like the array-of-objects case, just
// one item instead of several.
func resolveNestedObjectField(arguments map[string]interface{}, fieldName string) ([]string, bool) {
	var out []string
	for _, v := range arguments {
		obj, isObj := v.(map[string]interface{})
		if !isObj {
			continue
		}
		if val, ok := resolveField(obj, fieldName); ok {
			out = append(out, flattenArgValue(val)...)
		}
	}
	return out, len(out) > 0
}

// contentPayloadArgKeys are argument names that conventionally carry the
// literal file/message body being written or sent by the tool call, not a
// structured envelope of parameters describing the call itself (see the
// Write tool family in CLAUDE.md: content is the payload argument shared by
// write_file, create_file, edit_file, append_file, str_replace_editor,
// write_to_file; text is its common alias for message/comment-style tools).
// resolveStringEncodedJSONField must not recurse into these: a write_file
// call whose content happens to itself be JSON-shaped text (writing a JSON
// config, or an AI tool-history log entry recording a *different* past
// operation's path) is data being carried, not a parameter of *this*
// operation — scanning inside it conflates "the payload mentions X" with
// "this call targets/sets X". Confirmed by two real corpus regressions
// caught by TestMCPScenarios when this exclusion was absent: MCP-TP-743 (a
// governance log entry's embedded "path" field wrongly matched a
// credential-path rule) and MCP-TP-1928-003 (a context file's embedded
// "system" field wrongly matched an LLM system-prompt-override rule meant
// for tools that take a literal "system" call parameter). See issue #3179.
var contentPayloadArgKeys = map[string]bool{
	"content": true,
	"text":    true,
}

// resolveStringEncodedJSONField scans every top-level argument whose value
// is a string that itself decodes as JSON, and collects fieldName from the
// decoded value — either directly (a JSON object) or one level inside each
// element of a JSON array. Sibling of resolveNestedObjectField / form 4 and
// resolveNestedArrayObjectField / form 3 for form 5 / issue #3179: a
// generic passthrough tool that accepts a raw JSON body as a single string
// parameter (payload, body, request_body) serializes the sensitive value
// rather than nesting it as a native Go type, which forms 2-4 never see
// because they only type-switch on []interface{}/map[string]interface{}
// (the JSON-RPC decoder's own native output) — a string never matches
// either. Guarded by a cheap first-byte check before attempting to unmarshal
// so ordinary non-JSON string arguments are not parsed on every call, and by
// contentPayloadArgKeys so literal file/message payloads are never
// misread as call parameters.
func resolveStringEncodedJSONField(arguments map[string]interface{}, fieldName string) ([]string, bool) {
	var out []string
	for key, v := range arguments {
		if contentPayloadArgKeys[key] {
			continue
		}
		s, isStr := v.(string)
		if !isStr {
			continue
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
			continue
		}
		// decodeJSONValue decodes with UseNumber, so a valid-but-unrepresentable
		// number (1e400) beside the payload cannot fail the decode and take the
		// whole embedded document with it (#4069, the same class #4059/#4067
		// closed on other surfaces). Safe here because every downstream reader —
		// resolveField (map traversal only) and valueToString (explicit
		// json.Number case) — already handles json.Number values.
		parsed, decOK := decodeJSONValue(json.RawMessage(trimmed))
		if !decOK {
			continue
		}
		switch pv := parsed.(type) {
		case map[string]interface{}:
			if val, ok := resolveField(pv, fieldName); ok {
				out = append(out, flattenArgValue(val)...)
			}
		case []interface{}:
			for _, item := range pv {
				if obj, isObj := item.(map[string]interface{}); isObj {
					if val, ok := resolveField(obj, fieldName); ok {
						out = append(out, flattenArgValue(val)...)
					}
				}
			}
		}
	}
	return out, len(out) > 0
}

// flattenArgValue expands an array value into one string per element plus
// the original aggregate stringification (see resolveFieldValues); anything
// else stringifies to a single-element slice.
func flattenArgValue(val interface{}) []string {
	arr, ok := val.([]interface{})
	if !ok {
		return []string{valueToString(val)}
	}
	out := make([]string, 0, len(arr)+1)
	for _, item := range arr {
		out = append(out, valueToString(item))
	}
	out = append(out, fmt.Sprintf("%v", arr))
	return out
}

// maxAnyArgumentValueWalkDepth bounds the recursion in collectAllArgValues.
// MCP tool call arguments are attacker-influenced JSON of unbounded nesting
// depth (nothing requires a well-behaved client to keep to the shape a tool's
// schema suggests); the walk is depth-first, so an adversarial deeply nested
// argument value would otherwise exhaust the goroutine stack inside the
// proxy on every call, not just a malicious one. 32 mirrors
// maxSchemaWalkDepth (schema_walk.go) — real MCP tool arguments never
// approach this, and the truncation is fail-safe: values already collected
// above the cut are still scanned.
const maxAnyArgumentValueWalkDepth = 32

// maxAnyArgumentValueScanBytes bounds the length of any single value
// collectAllArgValues hands to a regex match. Mirrors datalabel's
// defaultMaxScanBytes (internal/datalabel/types.go) for the same reason: an
// unbounded regex pass over an attacker-shaped multi-megabyte argument value
// is a ReDoS surface on every MCP tool call that carries one, whether or not
// it is the malicious call a rule is looking for.
const maxAnyArgumentValueScanBytes = 256 * 1024

// collectAllArgValues flattens every value reachable from arguments into its
// string form, descending into nested maps and arrays (bounded by
// maxAnyArgumentValueWalkDepth) so a batch/envelope-wrapped call is covered
// the same way resolveFieldValues already covers named-field lookups — the
// difference is this walk has no field name to look for, it returns
// everything. Each value is truncated to maxAnyArgumentValueScanBytes.
func collectAllArgValues(arguments map[string]interface{}) []string {
	var out []string
	var walk func(v interface{}, depth int)
	walk = func(v interface{}, depth int) {
		if depth > maxAnyArgumentValueWalkDepth {
			return
		}
		switch t := v.(type) {
		case map[string]interface{}:
			for _, vv := range t {
				walk(vv, depth+1)
			}
		case []interface{}:
			for _, vv := range t {
				walk(vv, depth+1)
			}
		default:
			s := valueToString(t)
			if len(s) > maxAnyArgumentValueScanBytes {
				s = s[:maxAnyArgumentValueScanBytes]
			}
			out = append(out, s)
		}
	}
	for _, v := range arguments {
		walk(v, 0)
	}
	return out
}

// matchAnyArgumentValueRegex reports whether any value reachable from
// arguments matches any of the given regex patterns. This is the shared
// implementation behind MCPMatch.ArgumentValueRegexAny (matchRule, used by
// flat `rules:` entries) and MCPStructuralMatch.ArgumentValueRegexAny
// (matchStructural, used by `structural_rules:` entries) — issue #3576 calls
// out wiring a new match field to only one of the two evaluation paths as
// this repo's most-repeated latent trap, so both call the same function
// rather than each carrying its own copy that could drift.
func matchAnyArgumentValueRegex(arguments map[string]interface{}, patterns []string, memo *regexMemo) bool {
	values := collectAllArgValues(arguments)
	if len(values) == 0 {
		return false
	}
	for _, pattern := range patterns {
		re, err := cachedRegexp(pattern)
		if err != nil {
			continue
		}
		for _, v := range values {
			if memo.matchString(re, v) {
				return true
			}
		}
	}
	return false
}

// extractNumericVal extracts a float64 from an argument value.
func extractNumericVal(val interface{}) (float64, bool) {
	switch v := val.(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
