// voidnote — CLI for VoidNote
//
// Zero-knowledge self-destructing notes and live encrypted streams.
// Works from any shell, Dockerfile, GitHub Action, or AI agent.
//
// Usage:
//
//	voidnote send                              Create a note (content from stdin)
//	voidnote read  <url>                       Read and decrypt a note
//	voidnote stream create                     Create a Void Stream
//	voidnote stream write <url>                Write lines from stdin to a stream
//	voidnote stream watch <url>                Watch a stream, print messages to stdout
//	voidnote stream close <url>                Close a stream
//	voidnote login                             Save credentials
//	voidnote logout                            Remove saved credentials
//	voidnote status                            Show auth status and credit balance
//	voidnote list                              List recent notes
//	voidnote credits                           Show credit balance
//	voidnote credits buy                       Buy credits (crypto or card)
//	voidnote credits submit                    Submit crypto payment tx hash

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	voidnote "github.com/quantum-encoding/voidnote-go"
	"golang.org/x/term"
)

const (
	version    = "0.2.0"
	defaultBase = "https://voidnote.net"
)

func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "send":
		cmdSend(os.Args[2:])
	case "create": // alias for send
		cmdSend(os.Args[2:])
	case "read":
		cmdRead(os.Args[2:])
	case "stream":
		cmdStream(os.Args[2:])
	case "login":
		cmdLogin(os.Args[2:])
	case "logout":
		cmdLogout()
	case "status":
		cmdStatus(os.Args[2:])
	case "list":
		cmdList(os.Args[2:])
	case "credits":
		cmdCredits(os.Args[2:])
	case "version", "--version":
		fmt.Println("voidnote " + version)
	case "help", "--help", "-h":
		printHelp()
	default:
		die("unknown command %q — run 'voidnote help'", os.Args[1])
	}
}

// ── send ──────────────────────────────────────────────────────────────────────

func cmdSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	apiKey  := fs.String("api-key", "", "API key (or VOIDNOTE_API_KEY / saved credentials)")
	title   := fs.String("title", "", "Optional title (stored in plaintext)")
	views   := fs.Int("views", 1, "Max views before destruction (1–100)")
	expires := fs.String("expires", "24h", "Expiry: 1h, 6h, 24h, 3d, 7d, 30d")
	noteType := fs.String("type", "secure", "Note type: secure or pipe")
	quiet   := fs.Bool("quiet", false, "Only print the URL")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	key := resolveAPIKey(*apiKey)

	expiresIn, ok := parseExpiry(*expires)
	if !ok {
		die("--expires must be one of: 1h, 6h, 24h, 3d, 7d, 30d")
	}
	if *noteType != "secure" && *noteType != "pipe" {
		die("--type must be 'secure' or 'pipe'")
	}

	var content string
	if fs.NArg() > 0 {
		content = strings.Join(fs.Args(), " ")
	} else {
		raw, err := io.ReadAll(os.Stdin)
		must(err, "reading stdin")
		content = string(raw)
	}
	if strings.TrimSpace(content) == "" {
		die("no content — pipe something in or pass text as an argument")
	}

	result, err := voidnote.Create(content, voidnote.CreateOptions{
		APIKey:    key,
		Title:     *title,
		MaxViews:  *views,
		ExpiresIn: expiresIn,
		NoteType:  *noteType,
	})
	must(err, "send failed")

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(map[string]interface{}{
			"url":       result.URL,
			"expiresAt": result.ExpiresAt,
		})
		return
	}
	if *quiet {
		fmt.Println(result.URL)
		return
	}
	fmt.Println(result.URL)
	fmt.Fprintf(os.Stderr, "# expires: %s  views: %d  type: %s\n", result.ExpiresAt, *views, *noteType)
}

// ── read ──────────────────────────────────────────────────────────────────────

func cmdRead(args []string) {
	fs := flag.NewFlagSet("read", flag.ExitOnError)
	out     := fs.String("out", "", "Save decrypted content to file instead of stdout")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("usage: voidnote read <url>")
	}

	result, err := voidnote.Read(fs.Arg(0))
	must(err, "read failed")

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(map[string]interface{}{
			"content":   result.Content,
			"title":     result.Title,
			"viewCount": result.ViewCount,
			"maxViews":  result.MaxViews,
			"destroyed": result.Destroyed,
		})
		return
	}

	if *out != "" {
		must(os.WriteFile(*out, []byte(result.Content), 0600), "writing output file")
		fmt.Fprintf(os.Stderr, "# saved to %s\n", *out)
	} else {
		fmt.Print(result.Content)
		if len(result.Content) > 0 && result.Content[len(result.Content)-1] != '\n' {
			fmt.Println()
		}
	}

	if result.Destroyed {
		fmt.Fprintln(os.Stderr, "# note destroyed — this was the last view")
	}
}

// ── login ─────────────────────────────────────────────────────────────────────

func cmdLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	username := fs.String("username", "", "VoidNote username")
	fs.Parse(args)

	user := *username
	if user == "" {
		fmt.Fprint(os.Stderr, "Username: ")
		fmt.Fscan(os.Stdin, &user)
	}

	fmt.Fprint(os.Stderr, "Password: ")
	var password string
	if term.IsTerminal(int(os.Stdin.Fd())) {
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		must(err, "reading password")
		fmt.Fprintln(os.Stderr)
		password = string(raw)
	} else {
		fmt.Fscan(os.Stdin, &password)
	}

	// 1. Login to get session cookie
	loginBody, _ := json.Marshal(map[string]string{"username": user, "password": password})
	resp, err := http.Post(defaultBase+"/api/login", "application/json", bytes.NewReader(loginBody))
	must(err, "login request failed")
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		var e struct{ Error string `json:"error"` }
		json.Unmarshal(body, &e)
		die("login failed: %s", e.Error)
	}

	// Extract session cookie
	var sessionCookie string
	for _, c := range resp.Cookies() {
		if c.Name == "vn_session" {
			sessionCookie = c.Value
			break
		}
	}
	if sessionCookie == "" {
		die("login succeeded but no session cookie returned")
	}

	// 2. Get or generate API key
	client := &http.Client{Timeout: 10 * time.Second}

	acctReq, _ := http.NewRequest("GET", defaultBase+"/api/account", nil)
	acctReq.AddCookie(&http.Cookie{Name: "vn_session", Value: sessionCookie})
	acctResp, err := client.Do(acctReq)
	must(err, "fetching account")
	defer acctResp.Body.Close()

	acctBody, _ := io.ReadAll(acctResp.Body)
	var acct struct {
		Credits int     `json:"credits"`
		APIKey  *string `json:"apiKey"`
	}
	json.Unmarshal(acctBody, &acct)

	apiKey := ""
	if acct.APIKey != nil && *acct.APIKey != "" {
		apiKey = *acct.APIKey
	} else {
		// Generate a new API key
		regenReq, _ := http.NewRequest("POST", defaultBase+"/api/keys/regenerate", bytes.NewReader([]byte("{}")))
		regenReq.Header.Set("Content-Type", "application/json")
		regenReq.AddCookie(&http.Cookie{Name: "vn_session", Value: sessionCookie})
		regenResp, err := client.Do(regenReq)
		must(err, "generating API key")
		defer regenResp.Body.Close()

		regenBody, _ := io.ReadAll(regenResp.Body)
		var keyed struct{ APIKey string `json:"apiKey"` }
		json.Unmarshal(regenBody, &keyed)
		apiKey = keyed.APIKey
	}

	if apiKey == "" {
		die("could not obtain API key — try logging in via the website and copying your key")
	}

	// 3. Save to credentials file
	must(saveCredentials(user, apiKey), "saving credentials")

	fmt.Fprintf(os.Stderr, "✓ Logged in as %s  (%d credits)\n", user, acct.Credits)
	fmt.Fprintf(os.Stderr, "  API key: %s…\n", apiKey[:min(16, len(apiKey))])
	fmt.Fprintf(os.Stderr, "  Stored in: %s\n", credentialsPath())
}

// ── logout ────────────────────────────────────────────────────────────────────

func cmdLogout() {
	path := credentialsPath()
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "Not logged in.")
		} else {
			die("removing credentials: %v", err)
		}
		return
	}
	fmt.Fprintln(os.Stderr, "✓ Logged out — credentials removed.")
}

// ── status ────────────────────────────────────────────────────────────────────

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	key := resolveAPIKey("")

	acct := fetchAccount(key)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(acct)
		return
	}

	creds, _ := loadCredentials()
	username := creds["username"]
	if username == "" {
		username = "(API key auth)"
	}
	fmt.Printf("  User:    %s\n", username)
	fmt.Printf("  Credits: %d\n", acct.Credits)
	fmt.Printf("  API key: %s…\n", key[:min(16, len(key))])
}

// ── list ──────────────────────────────────────────────────────────────────────

func cmdList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	key := resolveAPIKey("")
	acct := fetchAccount(key)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(acct.Notes)
		return
	}

	if len(acct.Notes) == 0 {
		fmt.Fprintln(os.Stderr, "No notes yet.")
		return
	}

	fmt.Printf("  %-32s  %-20s  %s\n", "TOKEN", "EXPIRES", "VIEWS")
	fmt.Println("  " + strings.Repeat("─", 62))
	for _, n := range acct.Notes {
		title := n.Title
		if title == "" {
			title = n.TokenID[:12] + "…"
		}
		views := fmt.Sprintf("%d/%d", n.ViewCount, n.MaxViews)
		fmt.Printf("  %-32s  %-20s  %s\n", title, n.ExpiresAt[:16], views)
	}
}

// ── credits ───────────────────────────────────────────────────────────────────

func cmdCredits(args []string) {
	if len(args) == 0 {
		// Just show balance
		key := resolveAPIKey("")
		acct := fetchAccount(key)
		fmt.Printf("%d credits\n", acct.Credits)
		return
	}

	switch args[0] {
	case "buy":
		cmdCreditsBuy(args[1:])
	case "submit":
		cmdCreditsSubmit(args[1:])
	default:
		die("unknown credits subcommand %q — use 'buy' or 'submit'", args[0])
	}
}

func cmdCreditsBuy(args []string) {
	fs := flag.NewFlagSet("credits buy", flag.ExitOnError)
	bundle  := fs.String("bundle", "starter", "Bundle: test ($1), starter ($5), standard ($20), pro ($35)")
	chain   := fs.String("chain", "polygon", "Chain: polygon, base, arbitrum, ethereum, bitcoin, tron")
	token   := fs.String("token", "USDT", "Token: USDT, USDC, ETH, BTC, TRX")
	card    := fs.Bool("card", false, "Open the buy page in your browser (card / Apple Pay)")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	if *card {
		buyURL := defaultBase + "/buy"
		openBrowser(buyURL)
		fmt.Fprintln(os.Stderr, "Opening browser → "+buyURL)
		return
	}

	key := resolveAPIKey("")
	order, err := voidnote.CreateCryptoOrder(voidnote.CryptoOrderOptions{
		APIKey:   key,
		BundleID: *bundle,
		Chain:    *chain,
		Token:    *token,
	})
	must(err, "creating order")

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(order)
		return
	}

	fmt.Printf("\n  Order ID: %s\n", order.OrderID)
	fmt.Printf("  Send:     %s %s\n", order.Amount, order.Token)
	fmt.Printf("  To:       %s\n", order.ToAddress)
	fmt.Printf("  Chain:    %s\n", order.Chain)
	fmt.Printf("  Credits:  %d\n", order.Credits)
	fmt.Printf("  Expires:  %s\n\n", order.ExpiresAt)
	fmt.Fprintln(os.Stderr, "  After sending, run:")
	fmt.Fprintf(os.Stderr, "  voidnote credits submit --order %s --tx <tx-hash>\n\n", order.OrderID)
}

func cmdCreditsSubmit(args []string) {
	fs := flag.NewFlagSet("credits submit", flag.ExitOnError)
	orderID := fs.String("order", "", "Order ID from 'credits buy'")
	txHash  := fs.String("tx", "", "On-chain transaction hash")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	if *orderID == "" || *txHash == "" {
		die("--order and --tx are required")
	}

	key := resolveAPIKey("")
	result, err := voidnote.SubmitCryptoPayment(voidnote.SubmitPaymentOptions{
		APIKey:  key,
		OrderID: *orderID,
		TxHash:  *txHash,
	})
	must(err, "submitting payment")

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
		return
	}

	fmt.Printf("✓ Payment confirmed — +%d credits added\n", result.CreditsAdded)
	fmt.Printf("  New balance: %d credits\n", result.Credits)
}

// ── stream ────────────────────────────────────────────────────────────────────

func cmdStream(args []string) {
	if len(args) == 0 {
		printStreamHelp()
		os.Exit(0)
	}
	switch args[0] {
	case "create":
		cmdStreamCreate(args[1:])
	case "write":
		cmdStreamWrite(args[1:])
	case "watch":
		cmdStreamWatch(args[1:])
	case "close":
		cmdStreamClose(args[1:])
	case "help", "--help", "-h":
		printStreamHelp()
	default:
		die("unknown stream subcommand %q", args[0])
	}
}

func cmdStreamCreate(args []string) {
	fs := flag.NewFlagSet("stream create", flag.ExitOnError)
	apiKey  := fs.String("api-key", "", "API key")
	title   := fs.String("title", "", "Optional stream title")
	ttl     := fs.Int("ttl", 3600, "Lifetime seconds: 3600|21600|86400")
	quiet   := fs.Bool("quiet", false, "Only print the URL")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	key := resolveAPIKey(*apiKey)

	if *ttl != 3600 && *ttl != 21600 && *ttl != 86400 {
		die("--ttl must be 3600, 21600, or 86400")
	}

	stream, err := voidnote.CreateStream(voidnote.StreamOptions{
		APIKey: key,
		Title:  *title,
		TTL:    *ttl,
	})
	must(err, "stream create failed")

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(map[string]interface{}{"url": stream.URL, "expiresAt": stream.ExpiresAt})
		return
	}
	if *quiet {
		fmt.Println(stream.URL)
		return
	}
	fmt.Println(stream.URL)
	fmt.Fprintf(os.Stderr, "# expires: %s\n", stream.ExpiresAt)
	fmt.Fprintln(os.Stderr, "# write:  voidnote stream write "+stream.URL)
	fmt.Fprintln(os.Stderr, "# watch:  voidnote stream watch "+stream.URL)
	fmt.Fprintln(os.Stderr, "# close:  voidnote stream close "+stream.URL)
}

func cmdStreamWrite(args []string) {
	fs := flag.NewFlagSet("stream write", flag.ExitOnError)
	lineMode := fs.Bool("line", false, "Send each stdin line as a separate message (auto-enabled when stdin is piped)")
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("usage: voidnote stream write <url>")
	}
	token := extractToken(fs.Arg(0))
	if len(token) != 64 {
		die("invalid stream URL or token")
	}
	handle := voidnote.ResumeStream(token)

	// Auto-enable line mode when stdin is piped (not a TTY)
	stdinPiped := !term.IsTerminal(int(os.Stdin.Fd()))
	if stdinPiped || *lineMode {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024) // 1 MB max line
		for scanner.Scan() {
			text := scanner.Text()
			if text == "" {
				continue
			}
			must(handle.Write(text), "write failed")
			if !stdinPiped {
				fmt.Fprintln(os.Stderr, "# sent:", truncate(text, 60))
			}
		}
		must(scanner.Err(), "reading stdin")
	} else {
		raw, err := io.ReadAll(os.Stdin)
		must(err, "reading stdin")
		content := strings.TrimRight(string(raw), "\n")
		if content == "" {
			die("no content on stdin")
		}
		must(handle.Write(content), "write failed")
		fmt.Fprintln(os.Stderr, "# sent", len(content), "bytes")
	}
}

func cmdStreamWatch(args []string) {
	fs := flag.NewFlagSet("stream watch", flag.ExitOnError)
	raw     := fs.Bool("raw", false, "Output pure plaintext to stdout — one line per message, pipeable")
	jsonOut := fs.Bool("json", false, "Wrap each message in a JSON envelope")
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("usage: voidnote stream watch <url>")
	}

	// --raw auto-enables when stdout is piped (not a TTY)
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		*raw = true
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	events, err := voidnote.Watch(ctx, fs.Arg(0))
	must(err, "watch failed")

	for event := range events {
		if event.Err != nil {
			if !*raw {
				fmt.Fprintf(os.Stderr, "# error: %v\n", event.Err)
			}
			continue
		}
		switch {
		case *jsonOut:
			b, _ := json.Marshal(map[string]string{"message": event.Content})
			fmt.Println(string(b))
		default:
			fmt.Println(event.Content)
		}
	}
}

func cmdStreamClose(args []string) {
	fs := flag.NewFlagSet("stream close", flag.ExitOnError)
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("usage: voidnote stream close <url>")
	}
	token := extractToken(fs.Arg(0))
	if len(token) != 64 {
		die("invalid stream URL or token")
	}
	must(voidnote.ResumeStream(token).Close(), "close failed")
	fmt.Fprintln(os.Stderr, "# stream closed — all content destroyed")
}

// ── credentials ───────────────────────────────────────────────────────────────

func credentialsPath() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "voidnote", "credentials")
	}
	if runtime.GOOS == "windows" {
		if appdata := os.Getenv("APPDATA"); appdata != "" {
			return filepath.Join(appdata, "voidnote", "credentials")
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "voidnote", "credentials")
}

func saveCredentials(username, apiKey string) error {
	path := credentialsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, _ := json.Marshal(map[string]string{"username": username, "apiKey": apiKey})
	return os.WriteFile(path, data, 0600)
}

func loadCredentials() (map[string]string, error) {
	data, err := os.ReadFile(credentialsPath())
	if err != nil {
		return nil, err
	}
	var m map[string]string
	return m, json.Unmarshal(data, &m)
}

func resolveAPIKey(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv("VOIDNOTE_API_KEY"); v != "" {
		return v
	}
	if v := os.Getenv("VOIDNOTE_TOKEN"); v != "" {
		return v
	}
	if creds, err := loadCredentials(); err == nil {
		if key := creds["apiKey"]; key != "" {
			return key
		}
	}
	die("not authenticated — run 'voidnote login' or set VOIDNOTE_API_KEY")
	return ""
}

// ── account API ───────────────────────────────────────────────────────────────

type accountNote struct {
	TokenID   string `json:"token_id"`
	Title     string `json:"title"`
	MaxViews  int    `json:"max_views"`
	ViewCount int    `json:"view_count"`
	ExpiresAt string `json:"expires_at"`
}

type accountResponse struct {
	Credits int           `json:"credits"`
	APIKey  *string       `json:"apiKey"`
	Notes   []accountNote `json:"notes"`
}

func fetchAccount(apiKey string) *accountResponse {
	req, _ := http.NewRequest("GET", defaultBase+"/api/account", nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	must(err, "fetching account")
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		var e struct{ Error string `json:"error"` }
		json.Unmarshal(body, &e)
		die("account fetch failed: %s", e.Error)
	}

	var acct accountResponse
	must(json.Unmarshal(body, &acct), "parsing account response")
	return &acct
}

// ── helpers ───────────────────────────────────────────────────────────────────

var expiryMap = map[string]int{
	"1h": 1, "6h": 6, "24h": 24, "3d": 72, "7d": 168, "30d": 720,
}

func parseExpiry(s string) (int, bool) {
	v, ok := expiryMap[s]
	return v, ok
}

func extractToken(s string) string {
	for i := 0; i+64 <= len(s); i++ {
		candidate := s[i : i+64]
		if isHex(candidate) {
			return candidate
		}
	}
	return s
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: %v\n", msg, err)
		os.Exit(1)
	}
}

func die(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func openBrowser(rawURL string) {
	// Validate the URL before passing to shell
	if _, err := url.ParseRequestURI(rawURL); err != nil {
		return
	}
	switch runtime.GOOS {
	case "darwin":
		_ = runCmd("open", rawURL)
	case "linux":
		_ = runCmd("xdg-open", rawURL)
	case "windows":
		_ = runCmd("cmd", "/c", "start", rawURL)
	}
}

func runCmd(name string, args ...string) error {
	// #nosec G204 — URL is validated before this call
	cmd := exec.Command(name, args...)
	return cmd.Run()
}

// ── help ──────────────────────────────────────────────────────────────────────

func printHelp() {
	fmt.Print(`voidnote ` + version + ` — zero-knowledge self-destructing notes

USAGE
  voidnote <command> [flags]

COMMANDS
  send                      Encrypt and create a note (reads from stdin)
  read   <url>              Decrypt and print a note (consumes one view)
  login                     Save credentials to ~/.config/voidnote/credentials
  logout                    Remove saved credentials
  status                    Show auth status and credit balance
  list                      List your recent notes
  credits                   Show credit balance
  credits buy               Create a crypto payment order (or --card to open browser)
  credits submit            Submit tx hash after crypto payment
  stream create             Create a live Void Stream
  stream write  <url>       Write stdin to a stream
  stream watch  <url>       Watch a stream, print decrypted messages to stdout
  stream close  <url>       Close a stream (self-destructs all content)
  version                   Print version

AUTH
  After 'voidnote login', your API key is stored automatically.
  In CI: set VOIDNOTE_API_KEY or VOIDNOTE_TOKEN env var.

EXAMPLES
  echo "db-password-1234" | voidnote send
  voidnote send --views 3 --expires 6h --title "DB creds" < secrets.env
  voidnote send --type pipe --views 10 | tee /dev/stderr | xargs deploy.sh
  voidnote read https://voidnote.net/note/abc123... | pbcopy
  voidnote credits buy --bundle starter --chain polygon --token USDT
  voidnote credits submit --order <id> --tx 0x...
  voidnote credits buy --card

DOCS
  https://voidnote.net/cli
`)
}

func printStreamHelp() {
	fmt.Print(`voidnote stream — live encrypted real-time channels

SUBCOMMANDS
  create             Create a new Void Stream (costs 1 credit)
  write  <url>       Write stdin to a stream (--line for line-by-line)
  watch  <url>       Watch a stream, print messages live to stdout
  close  <url>       Close a stream (triggers self-destruct for all viewers)

FLAGS (create)
  --title   "..."    Optional plaintext title
  --ttl     N        Lifetime: 3600 (1h), 21600 (6h), 86400 (24h)

FLAGS (write)
  --line             Send each stdin line as a separate message
                     Auto-enabled when stdin is piped

FLAGS (watch)
  --raw              Pure plaintext to stdout, one line per message (pipeable)
                     Auto-enabled when stdout is piped
  --json             Wrap each message in a JSON envelope

PIPE EXAMPLES
  # Encrypted tail from a remote server
  journalctl -f | voidnote stream write $CHANNEL

  # Receive to a log file
  voidnote stream watch $CHANNEL --raw >> /var/log/remote.log

  # Live filtered view
  voidnote stream watch $CHANNEL | grep ERROR

  # Encrypted netcat — two terminals, one URL
  echo "hello" | voidnote stream write $CHANNEL
  voidnote stream watch $CHANNEL --raw

`)

}
