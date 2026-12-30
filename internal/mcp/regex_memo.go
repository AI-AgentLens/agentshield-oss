package mcp

import "regexp"

// regexMemo is one evaluation call's memo of regexp results (#4701).
//
// Why it exists: evaluate reads a call's arguments several times. There is
// the as-written reading, the case-folded one (#4194) and the other readings
// of evaluateReadings. On an AUDIT, attributeHarnessRead runs every reading
// again under the MCP tool name. Each reading runs the same rule patterns
// against the same argument strings: a Claude Code Write's `content` is the
// same string in all four readings of a macOS path whenever the fold leaves
// it unchanged. On a 234 KB Write, about 410 regex executions ran against
// `content` per call, and most were exact repeats.
//
// What it promises: a pure memo. A regexp's MatchString and
// FindAllStringIndex results depend only on the compiled program and the
// input string, so returning an earlier result for the same (pattern, input)
// cannot change any decision, rule list, reason or taxonomy. The memo never
// answers for a pair it has not computed. It does not decide what to skip.
//
// What identifies a pattern: re.String(), the source text given to
// regexp.Compile. Go's RE2 syntax carries every flag inline ((?i), (?s),
// (?m), (?U)), so equal source text compiles to the same program. The two
// ways to get different semantics from the same text are regexp.CompilePOSIX
// and Regexp.Longest. Nothing in this package uses either: every regexp
// handed to the memo comes from regexp.Compile, directly (matchArgPatterns)
// or through cachedRegexp. TestRegexMemo_NoPOSIXOrLongestInPackage pins that.
// The source text is used rather than the pointer because matchArgPatterns
// compiles a fresh *regexp.Regexp per call, so pointers are not canonical.
//
// What identifies a value: the whole input string, as a map key. Go map
// lookups hash the key and then compare the full key for equality, so a
// hash collision cannot return another input's answer. Hashing a large value
// costs far less than the NFA pass it replaces.
//
// Lifetime: evaluate creates one memo per call and puts it on the call's own
// copy of the evaluator (evaluateWithMemo). It is never stored on the shared
// evaluator or in a package variable, so nothing carries
// between requests, sessions or goroutines. It is garbage once the call
// returns. One call runs on one goroutine, so the memo needs no lock.
//
// A nil *regexMemo is valid and means "no memo": every method runs the
// regexp directly. The package's other entry points (the test helpers, the
// taxonomy pass in matchedArgValues) pass nil.
type regexMemo struct {
	// minBytes: values shorter than this are not memoized. This only
	// affects speed: a short path is cheaper to scan again than to hash and
	// store, and leaving it out keeps the memo small. The differential tests
	// run with minBytes 0, so every call site's memoized path is exercised.
	minBytes int

	match   map[regexMemoKey]bool
	findAll map[regexMemoKey][][]int

	// hits counts answers served from the memo (tests and diagnostics: a
	// differential with no hits would prove nothing about reuse).
	hits int

	// key builds the map key. It is always exactKey in production. It is a
	// field only so the differential test can install a deliberately lossy
	// key and show that the comparison detects it (the positive control).
	key func(pattern, value string) regexMemoKey
}

// regexMemoKey is (pattern source text, whole input value).
type regexMemoKey struct {
	pattern string
	value   string
}

// regexMemoMinBytes is the production threshold. Shorter values (tool
// names, paths, flags) go straight to the regexp. See regexMemo.minBytes.
const regexMemoMinBytes = 1024

func exactRegexMemoKey(pattern, value string) regexMemoKey {
	return regexMemoKey{pattern: pattern, value: value}
}

// newRegexMemo returns the memo for one evaluation call.
func newRegexMemo() *regexMemo {
	return newRegexMemoMin(regexMemoMinBytes)
}

func newRegexMemoMin(minBytes int) *regexMemo {
	return &regexMemo{
		minBytes: minBytes,
		match:    map[regexMemoKey]bool{},
		findAll:  map[regexMemoKey][][]int{},
		key:      exactRegexMemoKey,
	}
}

// matchString is re.MatchString(v), memoized.
func (m *regexMemo) matchString(re *regexp.Regexp, v string) bool {
	if m == nil || len(v) < m.minBytes {
		return re.MatchString(v)
	}
	k := m.key(re.String(), v)
	if r, ok := m.match[k]; ok {
		m.hits++
		return r
	}
	r := re.MatchString(v)
	m.match[k] = r
	return r
}

// findAllStringIndex is re.FindAllStringIndex(v, -1), memoized. The slices
// it returns may be shared with an earlier caller, so callers must treat
// them as read-only. Both callers do: hasCountingMatch only reads them, and
// excusedSpans appends their elements into a slice of its own before sorting
// it.
func (m *regexMemo) findAllStringIndex(re *regexp.Regexp, v string) [][]int {
	if m == nil || len(v) < m.minBytes {
		return re.FindAllStringIndex(v, -1)
	}
	k := m.key(re.String(), v)
	if r, ok := m.findAll[k]; ok {
		m.hits++
		return r
	}
	r := re.FindAllStringIndex(v, -1)
	m.findAll[k] = r
	return r
}

// entries is the number of memoized results (tests and diagnostics).
func (m *regexMemo) entries() int {
	if m == nil {
		return 0
	}
	return len(m.match) + len(m.findAll)
}
