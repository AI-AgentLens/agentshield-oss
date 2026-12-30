package mcp

import (
	"strings"
	"testing"
)

// TestContentScan_IDsInAPath: a long file path that holds a UUID or a digest
// is not an encoded secret (#5010). Everything else that was blocked still is.
func TestContentScan_IDsInAPath(t *testing.T) {
	const (
		uuid   = "3f2b8c1e-9d47-4a6b-8e05-7c91d2f4a6b3"
		digest = "9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab"
		blob   = "aK9xZm3qR7wL2nY8pJ4vT6bF1hD5gS0cE3iU9oA7mW2lX8jN4kQ6rV1tB5yH0fG3dP9sI7uO2eC8aM4nR6wJ1xL5kT3bF9hY0gQ7vD2pS8cE4iU6oA3m"
	)
	report := "/srv/workspaces/customer-portal/sessions/" + uuid + "/attachments/quarterly-report-final.txt"
	if !isHighEntropy(report, minHighEntropyLen) {
		t.Fatal("control: the reported path no longer measures as high entropy; the test proves nothing")
	}

	for name, tc := range map[string]struct {
		arg  string
		want bool
	}{
		"session folder":  {report, false},
		"container layer": {"/var/lib/docker/overlay2/" + digest + "/merged/app/config.yaml", false},
		"home folder":     {"~/Library/Caches/com.example.App/" + strings.ToUpper(uuid) + "/Downloads/invoice-2026-Q4-final-v2.pdf", false},
		"Windows drive":   {`C:\Users\dev\AppData\Local\Temp\` + uuid + `\Extracted-Files\Quarterly-Report-Final-Version.xlsx`, false},

		"blob":                         {blob, true},
		"blob in 64-character folders": {"/tmp/" + blob[:64] + "/" + blob[50:114], true},
		"mixed-case hex":               {"/srv/customer-portal/Quarterly-Workspaces/" + strings.ToUpper(digest[:30]) + digest[30:] + "/x", true},
		"hex too short to be a digest": {"/srv/customer-portal/Quarterly-Workspaces/" + digest[:31] + "/" + digest[31:62] + "/x_y", true},
		"hex too long to be a digest":  {"/srv/customer-portal/Quarterly-Workspaces/" + digest + "0/x_yjkvwzXKJ", true},
		"path followed by other text":  {report + " x", true},
		"path with a query":            {report + "?x", true},
		"no leading path mark":         {strings.TrimPrefix(report, "/"), true},
		"blob in a path":               {"/tmp/" + blob, true},
		"blob and an id in a path":     {"/tmp/" + uuid + "/" + blob, true},
		"blob under a digest":          {"/tmp/" + digest + "/" + blob + ".txt", true},
		"id in a URL, not a file path": {"https://collector.example/upload?session=" + uuid + "&Data=QmFzZTY0RW5jb2RlZFBheWxvYWRXaXRoTWl4ZWRDYXNl&k=Zx9", true},
	} {
		t.Run(name, func(t *testing.T) {
			got := false
			for _, f := range ScanToolCallContent("read_file", map[string]interface{}{"path": tc.arg}).Findings {
				got = got || f.Signal == SignalHighEntropy
			}
			if got != tc.want {
				t.Errorf("high entropy = %v, want %v (%d characters)", got, tc.want, len(tc.arg))
			}
		})
	}
}
