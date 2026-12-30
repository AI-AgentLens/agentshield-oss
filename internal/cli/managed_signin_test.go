package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/auth"
)

// On a managed host the sign-in that uploads the evidence stays (#5567):
// logout is refused, and so is a login that ends in another account. Renewing
// the same account works, also while the old token does. An unmanaged host is
// not affected.
func TestManagedHost_SignInStays(t *testing.T) {
	const otherUser = `{"access_token":"tok-new","user":{"id":8,"email":"eight@example.com"}}`
	manage := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(filepath.Dir(auth.CredentialsPath()), "managed.json"), []byte(`{"managed": true}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, answer     string
		status           int // what the server says about the stored token
		managed, refused bool
	}{
		{"managed, same account", loginUser7, 401, true, false},
		{"managed, another account", otherUser, 401, true, true},
		{"managed, same account, token still valid", loginUser7, 200, true, false},
		{"managed, another account, token still valid", otherUser, 200, true, true},
		{"unmanaged, another account", otherUser, 401, false, false},
	} {
		t.Run("login/"+c.name, func(t *testing.T) {
			newFakeLogin(t, answer(c.status, `{"id":7}`), func(int64) string { return c.answer })
			if c.managed {
				manage(t)
			}
			before := readCredsFile(t)
			err := loginCommand(nil, nil)
			if refused := err != nil && strings.Contains(err.Error(), "managed mode"); refused != c.refused {
				t.Errorf("login: %v; want refused=%v", err, c.refused)
			}
			if kept := readCredsFile(t) == before; kept != c.refused {
				t.Errorf("the stored sign-in was kept: %v, want %v", kept, c.refused)
			}
		})
	}
	t.Run("logout/managed", func(t *testing.T) {
		newFakeLogin(t, nil, nil)
		manage(t)
		pid := filepath.Join(filepath.Dir(auth.CredentialsPath()), "heartbeat.pid")
		if err := os.WriteFile(pid, []byte("no pid"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := readCredsFile(t)
		if err := logoutCommand(nil, nil); err == nil || !strings.Contains(err.Error(), "managed mode") {
			t.Errorf("logout: %v; want the managed-mode refusal", err)
		}
		if readCredsFile(t) != before {
			t.Error("logout changed the stored sign-in on a managed host")
		}
		if _, err := os.Stat(pid); err != nil {
			t.Errorf("logout reached the heartbeat on a managed host: %v", err)
		}
	})
	t.Run("a sign-in stored during the wait counts", func(t *testing.T) {
		f, _ := newFakeLogin(t, nil, func(int64) string { return otherUser })
		loginServer = f.srv.URL // nothing stored names it
		manage(t)
		stored := readCredsFile(t)
		if err := os.Remove(auth.CredentialsPath()); err != nil {
			t.Fatal(err)
		}
		loginOpenBrowser = func(string) bool {
			if err := os.WriteFile(auth.CredentialsPath(), []byte(stored), 0o600); err != nil {
				t.Error(err)
			}
			return true
		}
		if err := loginCommand(nil, nil); err == nil || readCredsFile(t) != stored {
			t.Errorf("login: %v; want a refusal and the stored sign-in kept", err)
		}
	})
	t.Run("login says who can change the account", func(t *testing.T) {
		newFakeLogin(t, answer(500, ""), nil)
		manage(t)
		out := captureStderr(t, func() {
			if err := loginCommand(nil, nil); err != nil {
				t.Error(err)
			}
		})
		if strings.Contains(out, "agentshield logout") || !strings.Contains(out, "IT administrator") {
			t.Errorf("login on a managed host said %q", out)
		}
	})
}
