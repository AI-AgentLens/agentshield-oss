package auth

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/logger"
)

const credentialsFile = "credentials.json"

// credentialsMaxBytes caps the credentials read (#4474). Save writes a
// server URL, one bearer token and a three-field user object, indented: a
// real file is around a kilobyte. 64 KiB is about fifty times that, and a
// file anywhere near it could not authenticate anyway: the token is sent in
// an Authorization header, and common front ends refuse a single header
// line far smaller (nginx's default is 8 KiB). Over the cap reads as no
// credentials, so a too-small cap would only stop the SaaS send, never
// change a verdict.
const credentialsMaxBytes = 64 << 10

// Credentials stores the authentication state from `agentshield login`.
type Credentials struct {
	Server string `json:"server"`
	Token  string `json:"token"`
	User   struct {
		ID    int64  `json:"id"`
		Email string `json:"email"`
		OrgID *int64 `json:"org_id,omitempty"`
	} `json:"user"`
}

// CredentialsPath returns the full path to the credentials file.
func CredentialsPath() string {
	return filepath.Join(configDir(), credentialsFile)
}

// Load reads credentials from ~/.agentshield/credentials.json.
// Returns nil, nil if the file does not exist, and equally when it is
// anything but a readable regular file of at most credentialsMaxBytes: a
// FIFO, a device, a directory, an oversized file, or one this user cannot
// read. A symlink is followed, and its target must pass the same check.
// Only a file that was read but does not parse is an error.
//
// The hook calls Load before it returns its verdict (sendRemoteAudit), so
// the read must never block: with a plain os.ReadFile, a FIFO at the path
// blocked open(2) with no writer and the hook gave no verdict at all
// (#4474; the #4057 FIFO class). Any process running as this user can
// plant one (#4393). "No credentials" means no SaaS send, which leaves the
// verdict untouched; that is why every such case folds into it.
func Load() (*Credentials, error) {
	data, ok := logger.ReadRegularFileCapped(CredentialsPath(), credentialsMaxBytes)
	if !ok {
		return nil, nil
	}

	var creds Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("parse credentials: %w", err)
	}
	return &creds, nil
}

// Save writes credentials to ~/.agentshield/credentials.json with 0600
// permissions, atomically: a hook that loads them during a re-login reads the
// old file or the new one. Between a truncate and a write it read none, and a
// hook with no credentials does not queue its event at all (#5301). A symlink
// is written through, as Load reads through one.
func Save(creds *Credentials) error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal credentials: %w", err)
	}

	path := CredentialsPath()
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	if err := replaceFile(path, data); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	return nil
}

// replaceFile writes data to a private temporary file beside path and renames
// it over path. On any error path is as it was.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), credentialsFile+".tmp-*") // 0600
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	// Windows refuses the rename while a hook has the file open to read it.
	for try := 0; err == nil; try++ {
		if err = os.Rename(tmp.Name(), path); err == nil {
			return nil
		}
		if try < 20 {
			err = nil
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp.Name())
	return err
}

// TokenExpiry returns when the token says it expires, and false when it does
// not say (an API token is not a JWT). It reads the token's own claims and does
// not verify them, so it is for display only: whether a token still works is
// the server's answer.
func (c *Credentials) TokenExpiry() (time.Time, bool) {
	parts := strings.Split(c.Token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp <= 0 || claims.Exp > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(int64(claims.Exp), 0), true
}

// Remove deletes the credentials file.
func Remove() error {
	err := os.Remove(CredentialsPath())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove credentials: %w", err)
	}
	return nil
}

func configDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".agentshield")
}
