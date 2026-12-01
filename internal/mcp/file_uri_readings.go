package mcp

import (
	"slices"
	"strings"
)

// The local readings of a file: URI (#5074, #5071).
//
// A client names a local file in a resources/read or resources/subscribe URI
// in more spellings than the matchers read. RFC 8089 makes
// file://localhost/x the same file as file:///x, and a file: URL
// percent-encodes its path (a profile "Jo Smith" is Jo%20Smith, and .ssh can
// be written %2essh), which the server decodes. blocked_resources,
// resource_rules, the config guard and the tool-call rules on
// resources/subscribe compare the URI as written, so the encoded or localhost
// spelling of a file they BLOCK decided AUDIT.
//
// fileURIReadings gives the plain file:/// spellings of such a URI. They are
// ADDITIONAL readings (CLAUDE.md invariant 2): the caller evaluates the URI as
// written, then each reading, and keeps a reading's verdict only when it is
// strictly more restrictive. A reading never replaces the URI. A file whose
// real name contains "%2e%2e" lies inside the directory the as-written URI
// names, and is outside it once decoded, so a decoder that replaced the URI
// would lower that BLOCK.

// fileURILocalPath reads rest, a file: URI after its "//", as a local path:
// rest itself when the authority is empty (file:///x), the part from the
// first "/" when the authority is localhost in any case (file://localhost/x),
// and ok false for any other authority, which names another host. It is the
// authority test spellingToPath has applied to tool-call paths since #4352,
// so the two readings agree on which file: URIs are local.
func fileURILocalPath(rest string) (string, bool) {
	if strings.HasPrefix(rest, "/") {
		return rest, true
	}
	i := strings.IndexByte(rest, '/')
	if i < 0 || !strings.EqualFold(rest[:i], "localhost") {
		return "", false
	}
	return rest[i:], true
}

// fileURIReadings returns the readings of uri that its as-written matchers do
// not read, each a "file:///" URI: the localhost authority dropped, and the
// path percent-decoded once, as the server decodes it. The decoder is
// pctDecodeLenient: a malformed escape (%zz, a trailing %) is left as written
// and the valid ones are still decoded, so one malformed escape cannot hide an
// encoded dot. Once, as the server decodes: %252e is the file named %2e.
//
// A reading equal to uri or to an earlier one is left out, so a plain
// file:/// URI has none. Nil when uri does not start with "file://" (the
// prefix main's guard reads), or names another host (file://example.com/x,
// file://127.0.0.1/x): what such a URI names is not a local path, and it keeps
// main's decision.
func fileURIReadings(uri string) []string {
	if !strings.HasPrefix(uri, "file://") {
		return nil
	}
	p, ok := fileURILocalPath(uri[len("file://"):])
	if !ok {
		return nil
	}
	var out []string
	for _, r := range []string{"file://" + p, "file://" + pctDecodeLenient(p, false)} {
		if r != uri && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}
