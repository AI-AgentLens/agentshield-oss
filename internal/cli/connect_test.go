package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/enterprise"
)

// #5604: on a managed host the heartbeat runs on managed.json's token, so a
// revocation must not touch the user's sign-in, even when both exist.
func TestConnectConfig_RevocationFollowsTheToken(t *testing.T) {
	const managed = `{"managed": true, "heartbeat": {"url": "https://saas.example/api/heartbeat", "token": "managed-token"}}`
	const signIn = `{"server": "https://saas.example", "token": "login-token", "user": {"email": "dev@example.com"}}`
	for _, c := range []struct {
		name, managed, signIn string
		token                 string // "" = connect refuses
		forgets               bool
	}{
		{"managed host with a sign-in", managed, signIn, "managed-token", false},
		{"managed host without one", managed, "", "managed-token", false},
		{"login install", "", signIn, "login-token", true},
		{"managed.json that says it is not managed", `{"managed": false}`, signIn, "login-token", true},
		{"neither", "", "", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			dir := filepath.Join(home, ".agentshield")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for f, body := range map[string]string{"managed.json": c.managed, "credentials.json": c.signIn} {
				if body == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, onRevoked, err := connectConfig(io.Discard)
			if c.token == "" {
				if err == nil {
					t.Fatal("connect started with no token at all")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Heartbeat.Token != c.token {
				t.Errorf("heartbeat token %q, want %q", cfg.Heartbeat.Token, c.token)
			}
			if (onRevoked != nil) != c.forgets {
				t.Errorf("a revocation forgets the sign-in = %v, want %v", onRevoked != nil, c.forgets)
			}
		})
	}
}

// #5618: a part with a URL and no token does not run. When no part runs,
// connect says what is missing instead of waiting on nothing.
func TestConnectParts(t *testing.T) {
	hb := func(token string) *enterprise.HeartbeatConf {
		return &enterprise.HeartbeatConf{URL: "https://saas.example/api/heartbeat", Token: token}
	}
	ps := func(token string) *enterprise.PolicySyncConf {
		return &enterprise.PolicySyncConf{URL: "https://saas.example/api/policy", Token: token}
	}
	for _, c := range []struct {
		name string
		cfg  enterprise.ManagedConfig
		want [3]bool // heartbeat, policy sync, watchdog
		err  string  // "" = connect starts
	}{
		{"both with a token", enterprise.ManagedConfig{Heartbeat: hb("t"), PolicySync: ps("t")}, [3]bool{true, true, false}, ""},
		{"a watchdog alone", enterprise.ManagedConfig{Watchdog: &enterprise.WatchdogConf{}}, [3]bool{false, false, true}, ""},
		{"a watchdog beside a heartbeat with no token", enterprise.ManagedConfig{Heartbeat: hb(""), Watchdog: &enterprise.WatchdogConf{}}, [3]bool{false, false, true}, ""},
		{"policy sync beside a heartbeat with no token", enterprise.ManagedConfig{Heartbeat: hb(""), PolicySync: ps("t")}, [3]bool{false, true, false}, ""},
		{"a heartbeat with no token", enterprise.ManagedConfig{Heartbeat: hb("")}, [3]bool{}, "no token for heartbeat:"},
		{"neither has a token", enterprise.ManagedConfig{Heartbeat: hb(""), PolicySync: ps("")}, [3]bool{}, "no token for heartbeat and policy_sync:"},
		{"nothing configured", enterprise.ManagedConfig{}, [3]bool{}, "no heartbeat, policy_sync, or watchdog"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, p, w, err := connectParts(&c.cfg)
			if got := [3]bool{h, p, w}; got != c.want {
				t.Errorf("runs %v, want %v", got, c.want)
			}
			if (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
				t.Errorf("error %v, want %q", err, c.err)
			}
		})
	}
}
