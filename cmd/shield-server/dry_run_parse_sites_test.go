package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A shield-server serving real HTTP in a child process takes a POST of each
// shape that pushes an interpreter-panicking pipeline through one of the
// interpreter's run-time parse sites (internal/dryrun parsesites_test.go),
// answers it, and still answers the next request. A panic on a goroutine the
// interpreter started is not recovered by net/http: it would end the server
// for every caller. An in-process httptest server would die with the test,
// so the server is a child.
func TestDryRun_ServerSurvivesParseSiteShapes(t *testing.T) {
	if os.Getenv("SHIELD_SERVER_CHILD_ADDR") != "" {
		t.Skip("child")
	}
	addrFile := filepath.Join(t.TempDir(), "addr")
	child := exec.Command(os.Args[0], "-test.run=^TestDryRun_ServerChild$", "-test.v")
	child.Env = append(os.Environ(), "SHIELD_SERVER_CHILD_ADDR="+addrFile)
	var out bytes.Buffer
	child.Stdout, child.Stderr = &out, &out
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = child.Wait()
		close(exited)
	}()
	defer func() {
		_ = child.Process.Kill()
		<-exited
	}()
	var addr string
	for i := 0; i < 300 && addr == ""; i++ {
		if b, err := os.ReadFile(addrFile); err == nil && len(b) > 0 {
			addr = string(b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if addr == "" {
		t.Fatalf("the child server did not start:\n%s", out.String())
	}
	post := func(cmd string) (int, string, error) {
		body, _ := json.Marshal(evaluateRequest{Command: cmd})
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Post("http://"+addr+"/v1/evaluate", "application/json", bytes.NewReader(body))
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		var r evaluateResponse
		_ = json.NewDecoder(resp.Body).Decode(&r)
		return resp.StatusCode, r.Decision, nil
	}
	p := `{ case x in ["0-*]") ;; esac; } | :`
	q := "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	shapes := []string{
		p,
		"eval " + q,
		"command -- eval " + q,
		"trap -- " + q + " EXIT",
		"trap - " + q + " EXIT",
		"cd /dev; echo " + q + " | . ./stdin",
		"PATH=/dev; echo " + q + " | source stdin",
		"echo " + q + " > /dev/null/agentshield-dry-run/agentshield-pipe-77; . /dev/null/agentshield-dry-run/agentshield-pipe-77",
		"alias zq='$( " + p + " )'; zq",
		"a=(1 2); unset 'a[$( " + p + " )]'",
		// A pattern word whose `;`, `&` or `|` the printed text would read
		// back as an operator (#5364 Opus pass 2).
		`eval 'y=1; z=${y#x;case x in ["0-*]") ;; esac|:}'`,
		`trap 'y=1; z=${y#x&case x in ["0-*]") ;; esac&}; wait' EXIT`,
	}
	for _, cmd := range shapes {
		code, decision, err := post(cmd)
		if err != nil || code != http.StatusOK || decision == "" {
			t.Errorf("%q: status %d decision %q err %v", cmd, code, decision, err)
		}
		select {
		case <-exited:
			t.Fatalf("%q: the server exited:\n%s", cmd, tail(out.String()))
		default:
		}
		if code, decision, err := post("ls -la"); err != nil || code != http.StatusOK || decision == "" {
			t.Fatalf("after %q: the next request got status %d decision %q err %v:\n%s", cmd, code, decision, err, tail(out.String()))
		}
	}
}

// TestDryRun_ServerChild is the child: a real shield-server on a loopback
// port, written to SHIELD_SERVER_CHILD_ADDR, serving until killed.
func TestDryRun_ServerChild(t *testing.T) {
	addrFile := os.Getenv("SHIELD_SERVER_CHILD_ADDR")
	if addrFile == "" {
		t.Skip("child only")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(addrFile, []byte(ln.Addr().String()), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = (&http.Server{Handler: sharedServer.Handler(), ReadHeaderTimeout: 5 * time.Second}).Serve(ln)
}

func tail(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "panic") {
			return strings.Join(lines[i:min(i+6, len(lines))], "\n")
		}
	}
	if len(lines) > 10 {
		lines = lines[len(lines)-10:]
	}
	return strings.Join(lines, "\n")
}
