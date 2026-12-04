package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/unknownmember4u/aegis/internal/audit"
	"github.com/unknownmember4u/aegis/internal/config"
	"github.com/unknownmember4u/aegis/internal/store"
)

const defaultCLIAddr = "http://127.0.0.1:8080"

var buildVersion = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "version":
		return runVersion(args[1:], getenv, stdout, stderr)
	case "health":
		return runHealth(args[1:], getenv, stdout, stderr)
	case "audit":
		return runAudit(args[1:], getenv, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runVersion(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output version in JSON format")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	version := strings.TrimSpace(getenv("AEGIS_VERSION"))
	if version == "" {
		version = buildVersion
	}

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]string{
			"version":    version,
			"go_version": runtime.Version(),
		})
		return 0
	}

	fmt.Fprintf(stdout, "aegisctl %s (%s)\n", version, runtime.Version())
	return 0
}

func runHealth(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addrFlag := fs.String("addr", "", "control plane base URL (defaults to AEGIS_HTTP_ADDR or http://127.0.0.1:8080)")
	timeout := fs.Duration("timeout", 5*time.Second, "HTTP request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	baseURL := resolveBaseURL(*addrFlag, getenv("AEGIS_HTTP_ADDR"))
	target := strings.TrimRight(baseURL, "/") + "/health/ready"

	client := &http.Client{Timeout: *timeout}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		fmt.Fprintf(stderr, "build health request: %v\n", err)
		return 1
	}

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "health check failed (%s): %v\n", target, err)
		return 1
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		fmt.Fprintf(stderr, "read health response: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, strings.TrimSpace(string(body)))
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func runAudit(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(stderr, "usage: aegisctl audit verify [--database-url <url>]")
		return 2
	}

	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbURLFlag := fs.String("database-url", "", "PostgreSQL connection URL (defaults to AEGIS_DATABASE_URL)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	dbURL := strings.TrimSpace(*dbURLFlag)
	if dbURL == "" {
		dbURL = strings.TrimSpace(getenv("AEGIS_DATABASE_URL"))
	}
	if dbURL == "" {
		fmt.Fprintln(stderr, "AEGIS_DATABASE_URL or --database-url is required")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	db, err := store.Open(ctx, store.PoolConfig{
		DatabaseURL:  dbURL,
		MaxOpenConns: 2,
		MaxIdleConns: 1,
	})
	if err != nil {
		fmt.Fprintf(stderr, "connect database (%s): %v\n", config.RedactDatabaseURL(dbURL), err)
		return 1
	}
	defer db.Close()

	report, err := audit.VerifyChain(ctx, db.Raw())
	if err != nil {
		fmt.Fprintf(stderr, "audit verification error: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)

	if !report.Valid {
		return 1
	}
	return 0
}

func resolveBaseURL(flagVal, envAddr string) string {
	raw := strings.TrimSpace(flagVal)
	if raw == "" {
		raw = strings.TrimSpace(envAddr)
	}
	if raw == "" {
		return defaultCLIAddr
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return "http://" + raw
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aegisctl <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  version         Show aegisctl version information")
	fmt.Fprintln(w, "  health          Check control plane readiness (/health/ready)")
	fmt.Fprintln(w, "  audit verify    Verify audit hash-chain integrity (read-only)")
}
