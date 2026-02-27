// voidnote — CLI for VoidNote
//
// Zero-knowledge self-destructing notes and live encrypted streams.
// Works from any shell, Dockerfile, GitHub Action, or AI agent.
//
// Usage:
//
//	voidnote read  <url>                       Read and decrypt a note
//	voidnote create                            Create a note (content from stdin)
//	voidnote stream create                     Create a Void Stream
//	voidnote stream write <url>                Write lines from stdin to a stream
//	voidnote stream watch <url>                Watch a stream, print messages to stdout
//	voidnote stream close <url>                Close a stream
//
// Flags:
//
//	--api-key  vn_...   Your API key (or set VOIDNOTE_API_KEY env var)
//	--title    "..."    Optional title for notes/streams
//	--views    N        Max view count for notes (default 1)
//	--ttl      N        Stream lifetime in seconds: 3600|21600|86400 (default 3600)
//	--quiet             Only print the URL on create, nothing else
//	--json              Output as JSON where applicable

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	voidnote "github.com/quantum-encoding/voidnote-go"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "read":
		cmdRead(os.Args[2:])
	case "create":
		cmdCreate(os.Args[2:])
	case "stream":
		cmdStream(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("voidnote " + version)
	case "help", "--help", "-h":
		printHelp()
	default:
		die("unknown command %q — run 'voidnote help'", os.Args[1])
	}
}

// ── read ─────────────────────────────────────────────────────────────────────

func cmdRead(args []string) {
	fs := flag.NewFlagSet("read", flag.ExitOnError)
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

	fmt.Print(result.Content)
	// Ensure newline if content doesn't end with one
	if len(result.Content) > 0 && result.Content[len(result.Content)-1] != '\n' {
		fmt.Println()
	}

	if result.Destroyed {
		fmt.Fprintln(os.Stderr, "# note destroyed — this was the last view")
	}
}

// ── create ───────────────────────────────────────────────────────────────────

func cmdCreate(args []string) {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	apiKey := fs.String("api-key", "", "API key (or VOIDNOTE_API_KEY)")
	title := fs.String("title", "", "Optional title (plaintext — keep non-sensitive)")
	views := fs.Int("views", 1, "Max views before destruction (1–100)")
	quiet := fs.Bool("quiet", false, "Only print the URL")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	key := resolveAPIKey(*apiKey)

	// Read content from stdin or positional arg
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
		APIKey:   key,
		Title:    *title,
		MaxViews: *views,
	})
	must(err, "create failed")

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
	fmt.Fprintf(os.Stderr, "# expires: %s  views: %d\n", result.ExpiresAt, *views)
}

// ── stream ───────────────────────────────────────────────────────────────────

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
	apiKey := fs.String("api-key", "", "API key (or VOIDNOTE_API_KEY)")
	title := fs.String("title", "", "Optional stream title")
	ttl := fs.Int("ttl", 3600, "Lifetime seconds: 3600|21600|86400")
	quiet := fs.Bool("quiet", false, "Only print the URL")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	key := resolveAPIKey(*apiKey)

	ttlValid := *ttl == 3600 || *ttl == 21600 || *ttl == 86400
	if !ttlValid {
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
		enc.Encode(map[string]interface{}{
			"url":       stream.URL,
			"expiresAt": stream.ExpiresAt,
		})
		return
	}

	if *quiet {
		fmt.Println(stream.URL)
		return
	}

	fmt.Println(stream.URL)
	fmt.Fprintf(os.Stderr, "# expires: %s\n", stream.ExpiresAt)
	fmt.Fprintln(os.Stderr, "# write to it:  voidnote stream write "+stream.URL)
	fmt.Fprintln(os.Stderr, "# watch it:     voidnote stream watch "+stream.URL)
	fmt.Fprintln(os.Stderr, "# close it:     voidnote stream close "+stream.URL)
}

func cmdStreamWrite(args []string) {
	fs := flag.NewFlagSet("stream write", flag.ExitOnError)
	line := fs.Bool("line", false, "Send each stdin line as a separate message (default: whole stdin as one message)")
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("usage: voidnote stream write <url>")
	}
	urlOrToken := fs.Arg(0)

	token := extractToken(urlOrToken)
	if len(token) != 64 {
		die("invalid stream URL or token")
	}
	handle := voidnote.ResumeStream(token)

	if *line {
		// Line mode: each line → one message
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			text := scanner.Text()
			if text == "" {
				continue
			}
			err := handle.Write(text)
			must(err, "write failed")
			fmt.Fprintln(os.Stderr, "# sent:", truncate(text, 60))
		}
		must(scanner.Err(), "reading stdin")
	} else {
		// Default: whole stdin as one message (good for piping command output)
		raw, err := io.ReadAll(os.Stdin)
		must(err, "reading stdin")
		content := strings.TrimRight(string(raw), "\n")
		if content == "" {
			die("no content on stdin")
		}
		err = handle.Write(content)
		must(err, "write failed")
		fmt.Fprintln(os.Stderr, "# sent", len(content), "bytes")
	}
}

func cmdStreamWatch(args []string) {
	fs := flag.NewFlagSet("stream watch", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Wrap each message in a JSON envelope")
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("usage: voidnote stream watch <url>")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	events, err := voidnote.Watch(ctx, fs.Arg(0))
	must(err, "watch failed")

	for event := range events {
		if event.Err != nil {
			fmt.Fprintf(os.Stderr, "# error: %v\n", event.Err)
			continue
		}
		if *jsonOut {
			b, _ := json.Marshal(map[string]string{"message": event.Content})
			fmt.Println(string(b))
		} else {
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

	handle := voidnote.ResumeStream(token)
	err := handle.Close()
	must(err, "close failed")
	fmt.Fprintln(os.Stderr, "# stream closed — all content destroyed")
}

// ── helpers ──────────────────────────────────────────────────────────────────

func resolveAPIKey(flag string) string {
	if flag != "" {
		return flag
	}
	if v := os.Getenv("VOIDNOTE_API_KEY"); v != "" {
		return v
	}
	die("API key required — pass --api-key or set VOIDNOTE_API_KEY")
	return ""
}

func extractToken(s string) string {
	// Pull 64-char hex token from a URL or return as-is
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

func printHelp() {
	fmt.Print(`voidnote — zero-knowledge self-destructing notes and live encrypted streams

USAGE
  voidnote <command> [flags]

COMMANDS
  read   <url>              Decrypt and print a note (consumes one view)
  create                    Create a note from stdin or argument
  stream create             Create a live Void Stream
  stream write  <url>       Write stdin to a stream
  stream watch  <url>       Watch a stream, print messages to stdout
  stream close  <url>       Close a stream (self-destructs)
  version                   Print version

GLOBAL FLAGS
  --api-key  vn_...   API key (or set VOIDNOTE_API_KEY env var)
  --quiet             Only print the URL on create commands
  --json              Output JSON

EXAMPLES
  # Create a one-view note from stdin
  echo "db-password-1234" | voidnote create --api-key vn_...

  # Read a note (prints to stdout, pipe anywhere)
  voidnote read https://voidnote.net/note/abc123... | pbcopy

  # Pipe a secret into a deploy script
  SECRET=$(voidnote read "$NOTE_URL")

  # Create a stream, then write to it
  URL=$(voidnote stream create --api-key vn_... --quiet)
  echo "$URL" | send-to-colleague
  ./deploy.sh 2>&1 | voidnote stream write "$URL" --line
  voidnote stream close "$URL"

  # Watch a stream (blocks until closed)
  voidnote stream watch https://voidnote.net/stream/abc123...

  # Use in a GitHub Actions step
  - run: echo "${{ secrets.DEPLOY_KEY }}" | voidnote create --quiet
    env:
      VOIDNOTE_API_KEY: ${{ secrets.VOIDNOTE_API_KEY }}

DOCS
  https://voidnote.net/how-it-works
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
                     Default: send all stdin as a single message

`)
}
