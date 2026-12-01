package mcp

import (
	"reflect"
	"strings"
	"testing"
)

// fileURIReadings is the reading itself: which spellings a URI adds to its
// as-written one (#5074, #5071). The decisions are pinned through the proxy
// in resource_uri_readings_5074_test.go.
func TestFileURIReadings(t *testing.T) {
	for _, r := range []struct {
		uri  string
		want []string
	}{
		// Nothing to add: the plain spelling is the only one.
		{"file:///home/u/.bashrc", nil},
		{"file:////home/u/.bashrc", nil},
		// Decoded once, valid escapes only.
		{"file:///home/u/%2ebashrc", []string{"file:///home/u/.bashrc"}},
		{"file:///home/u/%2E%2e", []string{"file:///home/u/.."}},
		{"file:///a/%252e", []string{"file:///a/%2e"}},
		{"file:///a/%zz/%2e", []string{"file:///a/%zz/."}},
		{"file:///a/%2e%", []string{"file:///a/.%"}},
		{"file:///a/%", nil},
		{"file:///a/%zz", nil},
		{"file:///a/b%2fc", []string{"file:///a/b/c"}},
		{"file:///a/%ff", []string{"file:///a/\xff"}},
		{"file:///a+b/%2e", []string{"file:///a+b/."}},
		// The localhost authority dropped, in any case; then decoded.
		{"file://localhost/home/u/.bashrc", []string{"file:///home/u/.bashrc"}},
		{"file://LOCALHOST/x", []string{"file:///x"}},
		{"file://localhost/home/u/%2Ebashrc", []string{"file:///home/u/%2Ebashrc", "file:///home/u/.bashrc"}},
		// Another host, or no path: no local reading.
		{"file://localhost", nil},
		{"file://example.com/x", nil},
		{"file://example.com/%2e", nil},
		{"file://127.0.0.1/x", nil},
		{"file://localhost.example.com/x", nil},
		{"file://localhost:8080/x", nil},
		{"file://%6Cocalhost/x", nil},
		// Not a file:// URI as main reads one.
		{"file:/home/u/%2ebashrc", nil},
		{"FILE:///home/u/%2ebashrc", nil},
		{"https://example.com/%2e", nil},
		{"myapp://x/%2e", nil},
		{"", nil},
	} {
		if got := fileURIReadings(r.uri); !reflect.DeepEqual(got, r.want) {
			t.Errorf("fileURIReadings(%q) = %q; want %q", r.uri, got, r.want)
		}
	}
}

// fileURILocalPath is the authority test spellingToPath has always applied
// (#4352): the resources reading and the tool-call reading agree on which
// file: URIs name a local path.
func TestFileURILocalPath_SameAsSpellingToPath(t *testing.T) {
	for _, uri := range []string{
		"file:///x/y", "file://localhost/x/y", "file://LocalHost/x", "file://example.com/x",
		"file://127.0.0.1/x", "file://localhost", "file://localhost.example.com/x", "file://localhost:8080/x",
	} {
		p, ok := fileURILocalPath(strings.TrimPrefix(uri, "file://"))
		sp, spOK := spellingToPath(uri, "/home/u")
		if ok != spOK || (ok && p != sp) {
			t.Errorf("%q: fileURILocalPath = %q, %v; spellingToPath = %q, %v", uri, p, ok, sp, spOK)
		}
	}
}
