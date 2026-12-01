package mcp

// maxEarlierToolReadings bounds the readings a tool cache keeps from
// tools/list responses before the latest one (#5078). It is not a new limit:
// it is ToolsListHardBlockCount, the manifest guard's limit on how many tools
// one listing may hold before it is treated as flooding. The latest response
// is always kept whole, as it was before the merge, so at the bound a cache
// forgets only readings main had already forgotten: the oldest are dropped
// first, and a tool that loses them decides as it did on main.
const maxEarlierToolReadings = ToolsListHardBlockCount

// toolReading is one (tool name, cached value) pair from a tools/list response.
type toolReading[V any] struct {
	name  string
	value V
}

// toolListingReadings is the state behind ToolDescriptionCache and
// ToolAnnotationCache: what every tools/list response this session said about
// each tool name, merged, so a tool from any page of a paginated listing, or
// from an earlier listing, is still decided with what its server declared
// (#5078).
//
// Before #5078 each response REPLACED the cache, so a tool on any page but the
// last was decided with no description and no annotations, and a duplicated
// name kept its last entry. The latest response's reading is still the
// primary one (last entry wins, as before); every other distinct reading
// worth keeping is an extra one, and the caches decide by the stricter of
// them. A response with a cursor and one without merge alike, so the merge
// needs no request correlation, and a re-list that omits or changes a tool
// keeps the old reading too.
//
// The zero value is an empty set of readings.
type toolListingReadings[V any] struct {
	latest  map[string]V     // the latest response: last entry per name
	entries []toolReading[V] // the latest response's entries, in order
	earlier []toolReading[V] // distinct kept readings of earlier responses, oldest first
	extra   map[string][]V   // name → kept readings other than latest[name]
}

// update merges one tools/list response. keep reports whether a value can
// make a decision stricter than the primary reading, so is worth keeping as an
// extra one; key identifies a reading for de-duplication. Caller holds the
// cache's write lock.
func (r *toolListingReadings[V]) update(tools []ToolDefinition, value func(ToolDefinition) V, keep func(V) bool, key func(string, V) string) {
	latest := make(map[string]V, len(tools))
	entries := make([]toolReading[V], 0, len(tools))
	inLatest := make(map[string]bool, len(tools))
	for _, t := range tools {
		v := value(t)
		latest[t.Name] = v
		entries = append(entries, toolReading[V]{t.Name, v})
		inLatest[key(t.Name, v)] = true
	}

	// The previous response's entries become earlier readings. Keep the
	// newest occurrence of each reading, skip the ones the latest response
	// repeats (they stay readings through entries), and stop at the bound, so
	// the oldest are the ones dropped.
	merged := append(append([]toolReading[V](nil), r.earlier...), r.entries...)
	seen := make(map[string]bool, len(merged))
	var kept []toolReading[V]
	for i := len(merged) - 1; i >= 0 && len(kept) < maxEarlierToolReadings; i-- {
		m := merged[i]
		k := key(m.name, m.value)
		if !keep(m.value) || inLatest[k] || seen[k] {
			continue
		}
		seen[k] = true
		kept = append(kept, m)
	}
	earlier := make([]toolReading[V], len(kept))
	for i, m := range kept {
		earlier[len(kept)-1-i] = m
	}

	// Index the extra readings per name: the latest response's other entries
	// for the name (a duplicated name, in order), then the earlier readings,
	// newest first.
	extra := make(map[string][]V)
	have := make(map[string]bool)
	add := func(name string, v V) {
		k := key(name, v)
		if !keep(v) || have[k] || k == key(name, latest[name]) {
			return
		}
		have[k] = true
		extra[name] = append(extra[name], v)
	}
	for _, e := range entries {
		add(e.name, e.value)
	}
	for i := len(earlier) - 1; i >= 0; i-- {
		add(earlier[i].name, earlier[i].value)
	}

	r.latest, r.entries, r.earlier, r.extra = latest, entries, earlier, extra
}

// readings returns the primary reading for name (the latest response's last
// entry, the zero value when the latest response did not list it) and the
// extra kept readings. Caller holds the cache's read lock.
func (r *toolListingReadings[V]) readings(name string) (primary V, extra []V) {
	return r.latest[name], r.extra[name]
}
