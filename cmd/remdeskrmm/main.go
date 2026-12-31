// Command remdeskrmm is the early-stage RemDesk RMM local monitoring agent.
// It collects host inventory and metrics, evaluates local thresholds, and
// emits versioned JSON events. It opens no network connections and executes
// no commands.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/agent"
	"github.com/nikbibamon/remdeskrmm/internal/auditlog"
	"github.com/nikbibamon/remdeskrmm/internal/controlplane"
	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/monitor"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
	"github.com/nikbibamon/remdeskrmm/internal/policy"
	"github.com/nikbibamon/remdeskrmm/internal/runbook"
	"github.com/nikbibamon/remdeskrmm/internal/stop"
)

const (
	versionSchema    = "remdeskrmm/version/v1"
	inventorySchema  = "remdeskrmm/inventory/v1"
	metricsSchema    = "remdeskrmm/metrics/v1"
	checkSchema      = "remdeskrmm/check/v1"
	exitOK           = 0
	exitWarn         = 1
	exitError        = 2
	defaultProcDir   = "/proc"
	defaultOSRelease = "/etc/os-release"
	defaultDiskPath  = "/"
	defaultInterval  = 30 * time.Second
)

var (
	version = "v0.2.0-dev"
	commit  = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitError
	}
	switch args[0] {
	case "version":
		return cmdVersion(args[1:], stdout, stderr)
	case "inventory":
		return cmdInventory(args[1:], stdout, stderr)
	case "metrics":
		return cmdMetrics(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "server":
		return cmdServer(args[1:], stdout, stderr)
	case "agent":
		return cmdAgent(args[1:], stdout, stderr)
	case "audit":
		return cmdAudit(args[1:], stdout, stderr)
	case "patches":
		return cmdPatches(args[1:], stdout, stderr)
	case "runbook":
		return cmdRunbook(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return exitError
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: remdeskrmm <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  version    Print version and build metadata as JSON")
	fmt.Fprintln(w, "  inventory  Print host inventory as JSON")
	fmt.Fprintln(w, "  metrics    Print a local metrics snapshot as JSON")
	fmt.Fprintln(w, "  check      Evaluate thresholds from a policy file")
	fmt.Fprintln(w, "  run        Periodically emit metrics and check events as JSONL")
	fmt.Fprintln(w, "  server     Run the fleet control plane (HTTPS/HTTP API)")
	fmt.Fprintln(w, "  agent      Send HTTPS heartbeats with a bounded local queue")
	fmt.Fprintln(w, "  audit      Verify the control-plane hash-chained audit log")
	fmt.Fprintln(w, "  patches    Read-only package update inventory (dpkg/apt metadata)")
	fmt.Fprintln(w, "  runbook    Validate runbook policies or build a dry-run rollout plan")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Local commands open no network connections and execute no commands.")
}

type versionOutput struct {
	Schema  string `json:"schema"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	return writeJSON(stdout, stderr, versionOutput{
		Schema:  versionSchema,
		Version: version,
		Commit:  commit,
		GOOS:    runtime.GOOS,
		GOARCH:  runtime.GOARCH,
	})
}

type inventoryOutput struct {
	Schema string `json:"schema"`
	inventory.Inventory
}

func cmdInventory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	procDir := fs.String("proc-dir", defaultProcDir, "path to the proc filesystem")
	osReleasePath := fs.String("os-release", defaultOSRelease, "path to os-release")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	return writeJSON(stdout, stderr, inventoryOutput{
		Schema:    inventorySchema,
		Inventory: inventory.Collect(*procDir, *osReleasePath),
	})
}

type metricsOutput struct {
	Schema string `json:"schema"`
	metrics.Snapshot
}

func cmdMetrics(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	fs.SetOutput(stderr)
	procDir := fs.String("proc-dir", defaultProcDir, "path to the proc filesystem")
	diskPath := fs.String("disk-path", defaultDiskPath, "filesystem path to measure")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	return writeJSON(stdout, stderr, metricsOutput{
		Schema:   metricsSchema,
		Snapshot: metrics.Collect(*procDir, *diskPath),
	})
}

type checkOutput struct {
	Schema           string         `json:"schema"`
	CheckedAt        string         `json:"checked_at"`
	Status           string         `json:"status"`
	Checks           []policy.Check `json:"checks"`
	CollectionErrors []string       `json:"collection_errors,omitempty"`
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to policy JSON (required)")
	procDir := fs.String("proc-dir", defaultProcDir, "path to the proc filesystem")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "check: --config is required")
		return exitError
	}
	cfg, err := policy.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "check:", err)
		return exitError
	}
	snapshot := metrics.Collect(*procDir, cfg.Thresholds.DiskPath)
	result := policy.Evaluate(cfg, snapshot, runtime.NumCPU())
	output := checkOutput{
		Schema:           checkSchema,
		CheckedAt:        snapshot.CollectedAt,
		Status:           result.Status,
		Checks:           result.Checks,
		CollectionErrors: snapshot.Errors,
	}
	if writeJSON(stdout, stderr, output) != exitOK {
		return exitError
	}
	switch result.Status {
	case policy.StatusOK:
		return exitOK
	case policy.StatusWarn:
		return exitWarn
	default:
		return exitError
	}
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to policy JSON (required)")
	procDir := fs.String("proc-dir", defaultProcDir, "path to the proc filesystem")
	interval := fs.Duration("interval", defaultInterval, "time between samples")
	once := fs.Bool("once", false, "emit one event and exit")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "run: --config is required")
		return exitError
	}
	if !*once && *interval <= 0 {
		fmt.Fprintf(stderr, "run: --interval must be positive, got %s\n", *interval)
		return exitError
	}
	cfg, err := policy.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "run:", err)
		return exitError
	}
	m := monitor.New(cfg, func() metrics.Snapshot {
		return metrics.Collect(*procDir, cfg.Thresholds.DiskPath)
	}, time.Now, runtime.NumCPU())
	if *once {
		if writeJSON(stdout, stderr, m.Tick()) != exitOK {
			return exitError
		}
		return exitOK
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := m.Run(ctx, *interval, stdout); err != nil {
		fmt.Fprintln(stderr, "run:", err)
		return exitError
	}
	return exitOK
}

func cmdServer(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:8091", "listen address")
	stateDir := fs.String("state-dir", "var/controlplane", "directory for state.json and metrics.jsonl")
	adminTokenFile := fs.String("admin-token-file", "", "path to admin bearer token file (0600, required)")
	readTokenFile := fs.String("read-token-file", "", "optional path to read-only bearer token file (0600)")
	policyPath := fs.String("policy", "", "path to threshold JSON policy (required)")
	runbookPolicy := fs.String("runbook-policy", "", "optional path to runbook policy JSON (read-only display)")
	stopFile := fs.String("stop-file", "", "local STOP latch file (default <state-dir>/STOP)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (optional; requires -tls-key)")
	tlsKey := fs.String("tls-key", "", "TLS private key file (optional; requires -tls-cert)")
	offlineAfter := fs.Duration("offline-after", 90*time.Second, "mark node offline after this duration without heartbeat")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	if *adminTokenFile == "" || *policyPath == "" {
		fmt.Fprintln(stderr, "server: --admin-token-file and --policy are required")
		return exitError
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fmt.Fprintln(stderr, "server: --tls-cert and --tls-key must be provided together")
		return exitError
	}
	srv, err := controlplane.New(controlplane.Config{
		AdminTokenFile:    *adminTokenFile,
		ReadTokenFile:     *readTokenFile,
		PolicyPath:        *policyPath,
		StateDir:          *stateDir,
		RunbookPolicyPath: *runbookPolicy,
		StopFile:          *stopFile,
		OfflineAfter:      *offlineAfter,
	})
	if err != nil {
		fmt.Fprintln(stderr, "server:", err)
		return exitError
	}
	defer srv.Close()
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			errCh <- httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errCh <- httpServer.ListenAndServe()
		}
	}()
	fmt.Fprintf(stdout, "remdeskrmm server listening on %s (tls=%t)\n", *addr, *tlsCert != "")
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		return exitOK
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(stderr, "server:", err)
			return exitError
		}
		return exitOK
	}
}

func cmdAgent(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverURL := fs.String("server", "", "control plane base URL (https required)")
	nodeID := fs.String("node-id", "", "node id (required)")
	tokenFile := fs.String("token-file", "", "node bearer token file (0600, required)")
	caFile := fs.String("ca-file", "", "optional PEM CA bundle for control plane TLS")
	queueFile := fs.String("queue-file", "var/agent-queue.jsonl", "bounded local queue file")
	maxQueue := fs.Int("max-queue", 100, "maximum queued heartbeats")
	interval := fs.Duration("interval", 30*time.Second, "heartbeat interval")
	once := fs.Bool("once", false, "send one heartbeat and exit")
	procDir := fs.String("proc-dir", defaultProcDir, "path to the proc filesystem")
	osReleasePath := fs.String("os-release", defaultOSRelease, "path to os-release")
	diskPath := fs.String("disk-path", defaultDiskPath, "filesystem path to measure")
	patchRoot := fs.String("patch-root", "/", "root for read-only dpkg/apt patch inventory; empty disables")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	if *serverURL == "" || *nodeID == "" || *tokenFile == "" {
		fmt.Fprintln(stderr, "agent: --server, --node-id and --token-file are required")
		return exitError
	}
	if !*once && *interval <= 0 {
		fmt.Fprintf(stderr, "agent: --interval must be positive, got %s\n", *interval)
		return exitError
	}
	var collectPatches func() patchinv.Summary
	if *patchRoot != "" {
		collectPatches = func() patchinv.Summary {
			return patchinv.Collect(*patchRoot, time.Now())
		}
	}
	a, err := agent.New(agent.Config{
		ServerURL: *serverURL,
		NodeID:    *nodeID,
		TokenFile: *tokenFile,
		CAFile:    *caFile,
		QueueFile: *queueFile,
		MaxQueue:  *maxQueue,
		Collect: func() (inventory.Inventory, metrics.Snapshot) {
			return inventory.Collect(*procDir, *osReleasePath), metrics.Collect(*procDir, *diskPath)
		},
		CollectPatches: collectPatches,
	})
	if err != nil {
		fmt.Fprintln(stderr, "agent:", err)
		return exitError
	}
	if *once {
		if err := a.RunOnce(context.Background()); err != nil {
			fmt.Fprintln(stderr, "agent:", err)
			return exitError
		}
		return exitOK
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx, *interval, func(err error) {
		fmt.Fprintln(stderr, "agent:", err)
	}); err != nil {
		fmt.Fprintln(stderr, "agent:", err)
		return exitError
	}
	return exitOK
}

func cmdPatches(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("patches", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "filesystem root containing var/lib/dpkg and var/lib/apt/lists")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	summary := patchinv.Collect(*root, time.Now())
	if writeJSON(stdout, stderr, summary) != exitOK {
		return exitError
	}
	if summary.Status != patchinv.StatusOK {
		return exitError
	}
	return exitOK
}

func cmdRunbook(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: remdeskrmm runbook <validate|dry-run> [flags]")
		return exitError
	}
	switch args[0] {
	case "validate":
		fs := flag.NewFlagSet("runbook validate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		policyPath := fs.String("policy", "", "path to runbook policy JSON (required)")
		if err := fs.Parse(args[1:]); err != nil {
			if err == flag.ErrHelp {
				return exitOK
			}
			return exitError
		}
		if *policyPath == "" {
			fmt.Fprintln(stderr, "runbook validate: --policy is required")
			return exitError
		}
		cfg, err := runbook.LoadPolicy(*policyPath)
		if err != nil {
			fmt.Fprintln(stderr, "runbook validate:", err)
			return exitError
		}
		return writeJSON(stdout, stderr, map[string]any{
			"schema":   "remdeskrmm/runbook_policy_check/v1",
			"valid":    true,
			"runbooks": len(cfg.Runbooks),
		})
	case "dry-run":
		fs := flag.NewFlagSet("runbook dry-run", flag.ContinueOnError)
		fs.SetOutput(stderr)
		policyPath := fs.String("policy", "", "path to runbook policy JSON (required)")
		runbookID := fs.String("runbook", "", "runbook id from policy (required)")
		targetsPath := fs.String("targets", "", "path to targets JSON (required)")
		appliedPath := fs.String("applied-file", "", "optional idempotency ledger JSON")
		stopFile := fs.String("stop-file", "var/STOP", "local STOP latch file")
		if err := fs.Parse(args[1:]); err != nil {
			if err == flag.ErrHelp {
				return exitOK
			}
			return exitError
		}
		if *policyPath == "" || *runbookID == "" || *targetsPath == "" {
			fmt.Fprintln(stderr, "runbook dry-run: --policy, --runbook and --targets are required")
			return exitError
		}
		cfg, err := runbook.LoadPolicy(*policyPath)
		if err != nil {
			fmt.Fprintln(stderr, "runbook dry-run:", err)
			return exitError
		}
		targets, err := runbook.LoadTargets(*targetsPath)
		if err != nil {
			fmt.Fprintln(stderr, "runbook dry-run:", err)
			return exitError
		}
		applied, err := runbook.LoadApplied(*appliedPath)
		if err != nil {
			fmt.Fprintln(stderr, "runbook dry-run:", err)
			return exitError
		}
		plan, err := runbook.PlanRunbook(cfg, *runbookID, targets, applied, stop.Active(*stopFile), time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			fmt.Fprintln(stderr, "runbook dry-run:", err)
			return exitError
		}
		return writeJSON(stdout, stderr, plan)
	default:
		fmt.Fprintf(stderr, "unknown runbook command %q\n", args[0])
		return exitError
	}
}

type auditVerifyOutput struct {
	Schema  string `json:"schema"`
	File    string `json:"file"`
	Valid   bool   `json:"valid"`
	Entries int    `json:"entries"`
	Error   string `json:"error,omitempty"`
}

func cmdAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(stderr, "usage: remdeskrmm audit verify --file <audit.jsonl>")
		return exitError
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "path to audit.jsonl (required)")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitError
	}
	if *file == "" {
		fmt.Fprintln(stderr, "audit verify: --file is required")
		return exitError
	}
	entries, err := auditlog.Verify(*file)
	out := auditVerifyOutput{
		Schema:  "remdeskrmm/audit_verify/v1",
		File:    *file,
		Valid:   err == nil,
		Entries: entries,
	}
	if err != nil {
		out.Error = err.Error()
	}
	code := writeJSON(stdout, stderr, out)
	if err != nil {
		return exitError
	}
	return code
}

func writeJSON(stdout, stderr io.Writer, value any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintln(stderr, "encode:", err)
		return exitError
	}
	return exitOK
}
