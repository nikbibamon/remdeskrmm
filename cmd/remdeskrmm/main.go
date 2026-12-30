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
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/monitor"
	"github.com/nikbibamon/remdeskrmm/internal/policy"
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
	version = "v0.1.0-dev"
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
	fmt.Fprintln(w)
	fmt.Fprintln(w, "No network connections are opened and no commands are executed.")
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

func writeJSON(stdout, stderr io.Writer, value any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintln(stderr, "encode:", err)
		return exitError
	}
	return exitOK
}
