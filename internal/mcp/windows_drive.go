package mcp

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Windows paths with no drive letter (#5061).
//
// On Windows `\Users\u\x` and `/Users/u/x` name a file on the current drive of
// the process that opens them. The rules never read the first as a path: one
// leading backslash is also how a POSIX file name may start. The config guard
// compares with a home directory that has a drive, so it missed both.
//
// Each check therefore gets one more reading on Windows, with the drive in
// front, and keeps it only when it is stricter. On any other platform there
// is no reading to add: the same string is another file there, and its
// decision stays as it was.

// currentDrive is the drive such a path is on ("C:"), or "" when there is
// none: off Windows, and in a working directory on a network share. A stdio
// MCP server inherits the proxy's working directory. A variable for the tests.
var currentDrive = func() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	v := filepath.VolumeName(wd)
	if len(v) != 2 || v[1] != ':' {
		return ""
	}
	// The guard's patterns carry the home directory's letter, in its case.
	if h := homeDir(); len(h) >= 2 && strings.EqualFold(h[:2], v) {
		return h[:2]
	}
	return v
}

// onCurrentDrive is p with the current drive in front, when p is one path
// that starts at the root of a drive it does not name: \x, /x or file:///x.
// Two separators start a network share, which has no drive.
func onCurrentDrive(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if len(p) >= 5 && strings.EqualFold(p[:5], "file:") {
		rest := p[5:]
		if strings.HasPrefix(rest, "//") {
			host, path, _ := strings.Cut(rest[2:], "/")
			if host != "" && !strings.EqualFold(host, "localhost") {
				return "", false
			}
			rest = "/" + path
		}
		if _, hasDrive := driveURIPath(rest); hasDrive {
			return "", false
		}
		p = rest
		// A file: URL percent-encodes the path, as in resourceGuardPath.
		if dec, err := url.PathUnescape(rest); err == nil {
			p = dec
		}
	}
	isSep := func(c byte) bool { return c == '/' || c == '\\' }
	if len(p) < 2 || len(p) >= 512 || !isSep(p[0]) || isSep(p[1]) || strings.ContainsAny(p, "\n\r\x00") {
		return "", false
	}
	drive := currentDrive()
	if drive == "" {
		return "", false
	}
	return drive + p, true
}

// currentDriveArguments returns a deep copy of arguments with every value
// that is such a path written with its drive, and whether any value changed.
//
// uris says whether a file: URI counts. It does for the config guard, which
// compares with paths. It does not for the rules: they match the URI as text,
// with or without a drive, and have their own readings of it
// (fileURIReadings). One more reading there would only win a tie and leave
// rule names out of the record.
func currentDriveArguments(arguments map[string]interface{}, uris bool) (map[string]interface{}, bool) {
	if currentDrive() == "" {
		return nil, false
	}
	return mapArgumentStrings(arguments, func(s string) string {
		if !uris && !strings.HasPrefix(strings.TrimSpace(s), "/") && !strings.HasPrefix(strings.TrimSpace(s), `\`) {
			return ""
		}
		p, _ := onCurrentDrive(s)
		return p
	})
}
