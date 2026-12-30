package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/auth"
	"github.com/AI-AgentLens/agentshield/internal/enterprise"
	"github.com/spf13/cobra"
)

var loginServer string

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate with AI Agent Lens",
	Long: `Log in to AI Agent Lens using the device authorization flow.

This will open your browser to complete authentication. If the browser
does not open, a URL and code will be printed for manual login.

After login, this agent will appear as active in your AI Agent Lens dashboard.

A sign-in lasts 30 days. When the server no longer accepts the stored one, run
login again: it is replaced once you have signed in, and until then events keep
waiting under the same account. On a managed machine the same account can also
renew before that; signing out or changing the account takes your IT
administrator.

  agentshield login
  agentshield login --server https://aiagentlens.com`,
	RunE: loginCommand,
}

func init() {
	loginCmd.Flags().StringVar(&loginServer, "server", "https://aiagentlens.com", "AI Agent Lens server URL")
	rootCmd.AddCommand(loginCmd)
}

// deviceCodeResponse from POST /api/auth/device-code
type deviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURL string `json:"verification_url"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// deviceTokenResponse from POST /api/auth/device-token
type deviceTokenResponse struct {
	AccessToken string `json:"access_token,omitempty"`
	TokenType   string `json:"token_type,omitempty"`
	Error       string `json:"error,omitempty"`
	User        *struct {
		ID    int64  `json:"id"`
		Email string `json:"email"`
		OrgID *int64 `json:"org_id,omitempty"`
	} `json:"user,omitempty"`
}

func loginCommand(cmd *cobra.Command, args []string) error {
	// A stored sign-in is replaced only when its own server refuses it. Moving
	// to another server takes a logout, as before: a refused token must not be
	// a shorter way to send this machine's events elsewhere.
	server := loginServer
	existing, _ := auth.Load()
	if existing != nil && existing.Token != "" {
		already := fmt.Sprintf("Already logged in as %s. Run 'agentshield logout' first to re-authenticate.\n", existing.User.Email)
		if enterprise.ManagedHost() {
			already = fmt.Sprintf("Already logged in as %s. This machine is managed; contact your IT administrator to change the account.\n", existing.User.Email)
		}
		if cmd != nil && cmd.Flags().Changed("server") && !sameServer(loginServer, existing.Server) {
			fmt.Fprint(os.Stderr, already)
			return nil
		}
		refused, err := signInRefused(existing)
		// A managed host has no logout, so login is also how the same account
		// renews a sign-in that still works; deviceLogin refuses another one.
		if !refused && (err != nil || !enterprise.ManagedHost()) {
			fmt.Fprint(os.Stderr, already)
			if err != nil {
				fmt.Fprintf(os.Stderr, "The sign-in could not be checked with %s: %v\n", existing.Server, err)
			}
			return nil
		}
		// The queue keys its events on the server too, so the default server
		// must not stand in for the one the waiting events belong to.
		server = existing.Server
		if refused {
			fmt.Printf("  The server no longer accepts your sign-in as %s. Sign in again to replace it.\n", existing.User.Email)
		} else {
			fmt.Printf("  Renewing the sign-in as %s.\n", existing.User.Email)
		}
	}

	err := deviceLogin(server, existing)
	if err != nil && existing != nil && existing.Token != "" {
		return fmt.Errorf("%w (your stored sign-in was not changed)", err)
	}
	return err
}

// sameServer compares two server URLs as the upload queue does
// (auditAccountKey): a trailing slash makes no difference.
func sameServer(a, b string) bool {
	return strings.TrimRight(a, "/") == strings.TrimRight(b, "/")
}

// signInRefused asks the server whether the stored token still works, through
// GET /api/auth/me. Only a 401 is a refusal. An error means the question was
// not answered (unreachable, a 5xx, a proxy's own page), and says nothing
// about the token.
func signInRefused(creds *auth.Credentials) (bool, error) {
	req, err := http.NewRequest("GET", creds.Server+"/api/auth/me", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+creds.Token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return true, nil
	case http.StatusOK:
		var me struct {
			ID int64 `json:"id"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&me) != nil || me.ID == 0 {
			return false, fmt.Errorf("the answer was not from AI Agent Lens")
		}
		return false, nil
	}
	return false, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
}

// warnStrandedEvents says how many waiting events the new sign-in cannot
// upload, before it replaces the old one. The uploader sets them aside
// (audit_queue.go, "recorded under another account").
func warnStrandedEvents(creds *auth.Credentials) {
	dir := auditQueueDir()
	n := queuedForOtherAccounts(dir, auditAccountKey(creds))
	if n == 0 {
		return
	}
	fmt.Printf("\n  ⚠  %d waiting event(s) were recorded under another account or server and will NOT be sent as %s (%s).\n",
		n, creds.User.Email, creds.Server)
	fmt.Printf("     They are set aside on this machine, as many as fit in %d MB: %s\n",
		auditDeadMaxBytes>>20, filepath.Join(dir, auditDeadFileName))
}

// Seams for the tests: a browser, the clipboard, and the poll's time unit.
var (
	loginOpenBrowser = openBrowser
	loginCopyCode    = copyToClipboard
	loginPollUnit    = time.Second
)

// deviceLogin runs the device flow against server and stores the credentials
// once it has them. Nothing on disk changes before that: a cancelled or failed
// sign-in leaves the old file in place.
func deviceLogin(server string, existing *auth.Credentials) error {
	// Step 1: Request device code
	resp, err := http.Post(server+"/api/auth/device-code", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		return fmt.Errorf("failed to contact server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %d — is the server URL correct?", resp.StatusCode)
	}

	var dcResp deviceCodeResponse
	if err := json.NewDecoder(resp.Body).Decode(&dcResp); err != nil {
		return fmt.Errorf("invalid server response: %w", err)
	}

	// Step 2: Try to open browser
	verifyURL := dcResp.VerificationURL
	if verifyURL == "" {
		verifyURL = "https://app.aiagentlens.com/verify"
	}

	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════════════════╗")
	fmt.Printf("  ║  Your code: %-37s║\n", dcResp.UserCode)
	fmt.Println("  ╚══════════════════════════════════════════════════╝")

	// Copy code to clipboard
	if loginCopyCode(dcResp.UserCode) {
		fmt.Println("  (copied to clipboard)")
	}
	fmt.Println()

	verifyWithCode := verifyURL + "?code=" + dcResp.UserCode
	browserOpened := loginOpenBrowser(verifyWithCode)
	if browserOpened {
		fmt.Printf("  Browser opened — code pre-filled. Just click Verify.\n  %s\n\n", verifyWithCode)
	} else {
		fmt.Printf("  Could not open browser. Visit this URL:\n  %s\n\n", verifyWithCode)
	}

	fmt.Println("  Waiting for authentication...")

	// Step 3: Poll for token
	interval := dcResp.Interval
	if interval <= 0 {
		interval = 5
	}
	expiresAt := time.Now().Add(time.Duration(dcResp.ExpiresIn) * time.Second)

	client := &http.Client{Timeout: 10 * time.Second}

	for time.Now().Before(expiresAt) {
		time.Sleep(time.Duration(interval) * loginPollUnit)

		tokenResp, err := pollDeviceToken(client, server, dcResp.DeviceCode)
		if err != nil {
			continue // network error, retry
		}

		if tokenResp.Error == "authorization_pending" {
			continue
		}
		if tokenResp.Error == "slow_down" {
			interval += 2
			continue
		}
		if tokenResp.Error == "expired_token" {
			return fmt.Errorf("device code expired — please try again")
		}
		if tokenResp.Error != "" {
			return fmt.Errorf("authentication failed: %s", tokenResp.Error)
		}

		if tokenResp.AccessToken == "" {
			continue // not an answer to the poll: a proxy's page, a 5xx
		}

		// Success — save credentials
		creds := &auth.Credentials{
			Server: server,
			Token:  tokenResp.AccessToken,
		}
		if tokenResp.User != nil {
			creds.User.ID = tokenResp.User.ID
			creds.User.Email = tokenResp.User.Email
			creds.User.OrgID = tokenResp.User.OrgID
		}

		// The same account may renew its sign-in on a managed host; another
		// one may not. Another server already takes a logout (loginCommand).
		// Read again: the poll waits for minutes, and the first read may have
		// found no file.
		if stored, _ := auth.Load(); stored != nil && stored.Token != "" && auditAccountKey(stored) != auditAccountKey(creds) {
			if err := enterprise.CheckSignInChangeAllowed(); err != nil {
				return err
			}
		}
		if existing != nil {
			warnStrandedEvents(creds)
		}
		if err := auth.Save(creds); err != nil {
			return fmt.Errorf("failed to save credentials: %w", err)
		}
		resumeAuditUpload()

		// Send initial heartbeat to register agent
		sendInitialHeartbeat(client, creds)

		fmt.Println()
		fmt.Printf("  ✅ Logged in as %s\n", creds.User.Email)

		// Start background heartbeat daemon
		if err := heartbeatStart(); err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: could not start heartbeat daemon: %v\n", err)
			fmt.Println("  Run 'agentshield connect' manually to keep the agent online.")
		} else {
			fmt.Println("  Heartbeat daemon started — agent will stay online.")
		}
		fmt.Println()
		return nil
	}

	return fmt.Errorf("authentication timed out — please try again")
}

func pollDeviceToken(client *http.Client, server, deviceCode string) (*deviceTokenResponse, error) {
	body, _ := json.Marshal(map[string]string{"device_code": deviceCode})
	resp, err := client.Post(server+"/api/auth/device-token", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	var tokenResp deviceTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, err
	}
	return &tokenResp, nil
}

func sendInitialHeartbeat(client *http.Client, creds *auth.Credentials) {
	hostname := stableHostname()
	hooks := enterprise.DetectHooks()
	payload, _ := json.Marshal(map[string]any{
		"hostname":      hostname,
		"os":            runtime.GOOS,
		"arch":          runtime.GOARCH,
		"agent_version": Version,
		"mode":          "standalone",
		"hooks":         hooks,
	})

	req, err := http.NewRequest("POST", creds.Server+"/api/heartbeat", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.Token)

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

func copyToClipboard(text string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "linux":
		cmd = exec.Command("xclip", "-selection", "clipboard")
	default:
		return false
	}
	cmd.Stdin = bytes.NewReader([]byte(text))
	return cmd.Run() == nil
}

func openBrowser(url string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return false
	}
	return cmd.Start() == nil
}
