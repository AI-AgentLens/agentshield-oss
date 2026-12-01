package mcp

import "sync"

// ToolDescriptionCache caches tool descriptions from the session's tools/list
// responses. A tools/call message carries only the tool name and arguments — the
// description that description-driven semantic rules (ClassifyToolIntent's
// classifyDescription signal) classify against lives in the tools/list
// response and must be cached session-side so a later tools/call can be
// evaluated with it.
//
// Before this cache existed, the stdio and HTTP proxies (internal/mcp/proxy.go,
// http_proxy.go) always evaluated tools/call with an empty description — only
// the agentless /v1/evaluate surface (cmd/shield-server) and the scenario test
// harness ever passed a real one. Every BLOCK that depends on the description
// signal was therefore inert on live proxy traffic while still grading as a
// pass in the corpus (#3692).
//
// Responses merge (#5078, toolListingReadings): a tool from any page of a
// paginated listing keeps its description, and when one name was described
// more than once (two pages, a duplicate inside one page, a re-list that
// changed it) every distinct description is a reading. Two descriptions
// cannot be ordered on their own, so HandleToolCall evaluates the call once
// per reading and keeps the strictest result, the latest response's reading
// first: ties keep its record, and no reading can lower it.
type ToolDescriptionCache struct {
	mu sync.RWMutex
	r  toolListingReadings[string]
}

// NewToolDescriptionCache returns an initialized, empty cache.
func NewToolDescriptionCache() *ToolDescriptionCache {
	return &ToolDescriptionCache{}
}

// Update merges the descriptions of one tools/list response into the cache.
// Tools with no description are stored as "". An empty description is never
// kept as an extra reading: the description signal only adds intent scores,
// so "" decides no stricter than any description.
func (c *ToolDescriptionCache) Update(tools []ToolDefinition) {
	c.mu.Lock()
	c.r.update(tools,
		func(t ToolDefinition) string { return t.Description },
		func(d string) bool { return d != "" },
		func(name, d string) string { return name + "\x00" + d })
	c.mu.Unlock()
}

// Get returns the latest response's description for toolName (its last entry
// there), or "" if the latest response did not list the tool — what the cache
// held before #5078. It is one reading; a tools/call is decided over every
// reading, through Readings.
func (c *ToolDescriptionCache) Get(toolName string) string {
	c.mu.RLock()
	desc, _ := c.r.readings(toolName)
	c.mu.RUnlock()
	return desc
}

// Readings returns every description to evaluate a tools/call of toolName
// with: Get's first (possibly ""), then each other distinct description the
// session's tools/list responses gave the name, at most maxEarlierToolReadings
// of them from earlier responses. Never empty.
func (c *ToolDescriptionCache) Readings(toolName string) []string {
	c.mu.RLock()
	primary, extra := c.r.readings(toolName)
	c.mu.RUnlock()
	return append([]string{primary}, extra...)
}
