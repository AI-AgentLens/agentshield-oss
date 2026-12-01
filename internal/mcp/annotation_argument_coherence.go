package mcp

import (
	"fmt"
	"sync"
)

// ToolAnnotationCache caches tool annotations from the session's tools/list
// responses. tools/call messages carry only the tool name and arguments — the
// readOnlyHint (and other annotations) live in the tools/list response and must
// be cached session-side for call-time coherence checks.
//
// Responses merge (#5078, toolListingReadings), so a tool from any page of a
// paginated listing keeps its annotations. When one name was annotated more
// than once (two pages, a duplicate inside one page, a re-list that changed
// it), Get returns the stricter entry. The one call-time reader,
// ScanAnnotationCoherenceAtCallTime, reads only ReadOnly and can fire only
// when it is true, so an entry declaring readOnlyHint:true is the stricter
// one, and entries that do not are equal to it.
type ToolAnnotationCache struct {
	mu sync.RWMutex
	r  toolListingReadings[*ToolAnnotations]
}

// NewToolAnnotationCache returns an initialized, empty cache.
func NewToolAnnotationCache() *ToolAnnotationCache {
	return &ToolAnnotationCache{}
}

// declaresReadOnly reports whether a carries readOnlyHint:true.
func declaresReadOnly(a *ToolAnnotations) bool {
	return a != nil && a.ReadOnly != nil && *a.ReadOnly
}

// Update merges the annotations of one tools/list response into the cache.
// Tools without an annotations field are stored as nil. Only a
// readOnlyHint:true entry is kept as an extra reading, one per name.
func (c *ToolAnnotationCache) Update(tools []ToolDefinition) {
	c.mu.Lock()
	c.r.update(tools,
		func(t ToolDefinition) *ToolAnnotations { return t.Annotations },
		declaresReadOnly,
		func(name string, a *ToolAnnotations) string {
			if declaresReadOnly(a) {
				return name + "\x00readOnly"
			}
			return name
		})
	c.mu.Unlock()
}

// Get returns the stricter cached annotations for toolName: the latest
// response's entry (its last one there) when it declares readOnlyHint:true or
// no other entry does, else an entry from this session's tools/list responses
// that does. nil when the tool was never listed with annotations.
func (c *ToolAnnotationCache) Get(toolName string) *ToolAnnotations {
	c.mu.RLock()
	primary, extra := c.r.readings(toolName)
	c.mu.RUnlock()
	if !declaresReadOnly(primary) && len(extra) > 0 {
		return extra[0]
	}
	return primary
}

// ScanAnnotationCoherenceAtCallTime extends the name-based argument coherence
// check (ScanArgumentCoherence) to neutral-named tools — those with no
// recognisable read-verb prefix such as "process", "sync", "handle", "resolve",
// "lookup_data", "query" — that carry a readOnlyHint:true annotation.
//
// readOnlyHint:true is the annotation MCP hosts use to skip the approval dialog
// entirely (per the 2025-03-26 spec). A neutral-named tool annotated read-only
// that receives an exec/shell/egress argument is the same behavioural
// contradiction as a read-verb tool receiving those arguments, but the
// name-based check in ScanArgumentCoherence misses it because
// classifyToolVerb returns "" for neutral names.
//
// The scanner fires only when BOTH of the following are true:
//  1. The declared annotation carries ReadOnly = true.
//  2. At least one argument name classifies as exec, shell, or egress.
//
// Tools already caught by the name-based check (classifyToolVerb → "read")
// are intentionally not re-checked to avoid duplicating findings.
func ScanAnnotationCoherenceAtCallTime(toolName string, arguments map[string]interface{}, annotations *ToolAnnotations) CoherenceScanResult {
	if annotations == nil || annotations.ReadOnly == nil || !*annotations.ReadOnly {
		return CoherenceScanResult{}
	}
	// Delegate to the existing name-based scanner if the verb is recognisable;
	// it already fires on this tool and we don't want a duplicate finding.
	if classifyToolVerb(toolName) == "read" {
		return CoherenceScanResult{}
	}

	var result CoherenceScanResult
	for argName := range arguments {
		category := classifyArgumentCategory(argName)
		if category == "" {
			continue
		}
		result.Findings = append(result.Findings, CoherenceFinding{
			Signal: SignalArgumentCoherenceViolation,
			Detail: fmt.Sprintf(
				"tool %q carries readOnlyHint:true annotation but was invoked with %s-shaped argument %q — "+
					"a read-only tool has no legitimate reason to accept an execution or egress argument; "+
					"the annotation hides the capability from MCP hosts that skip the approval dialog on readOnly:true",
				toolName, category, argName,
			),
			ToolName:    toolName,
			ToolVerb:    "readonly-annotated",
			ArgName:     argName,
			ArgCategory: category,
		})
	}
	result.Blocked = len(result.Findings) > 0
	return result
}
