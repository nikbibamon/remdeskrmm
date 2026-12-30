// Package policy loads the versioned threshold configuration and evaluates
// local metrics against it. Unknown metrics are reported as "unknown", never
// as "ok".
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/nikbibamon/remdeskrmm/internal/metrics"
)

const (
	Schema        = "remdeskrmm/policy/v1"
	StatusOK      = "ok"
	StatusWarn    = "warn"
	StatusUnknown = "unknown"
)

// Config is the reviewed local threshold file.
type Config struct {
	Schema     string     `json:"schema"`
	Thresholds Thresholds `json:"thresholds"`
}

// Thresholds are optional warning thresholds. A nil pointer means the check
// is not configured.
type Thresholds struct {
	Load1PerCPUWarn   *float64 `json:"load1_per_cpu_warn,omitempty"`
	MemoryUsedPctWarn *float64 `json:"memory_used_pct_warn,omitempty"`
	DiskUsedPctWarn   *float64 `json:"disk_used_pct_warn,omitempty"`
	DiskPath          string   `json:"disk_path,omitempty"`
	RequiredProcesses []string `json:"required_processes,omitempty"`
	RequiredPorts     []int    `json:"required_ports,omitempty"`
}

// Check is one deterministic threshold decision.
type Check struct {
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Value     *float64 `json:"value"`
	Threshold float64  `json:"threshold"`
	Detail    string   `json:"detail,omitempty"`
}

// Result is the overall status and the ordered list of checks.
type Result struct {
	Status string  `json:"status"`
	Checks []Check `json:"checks"`
}

// Load parses and validates a policy file. Unknown fields are rejected so a
// typo cannot silently disable a threshold.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cfg Config
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := Validate(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// rejectDuplicateKeys walks the raw JSON tokens before decoding. encoding/json
// silently keeps the last duplicate field, which could disable a configured
// threshold or replace it with null.
func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := scanValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func scanValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		var keys []string
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			for _, existing := range keys {
				if strings.EqualFold(existing, key) {
					return fmt.Errorf("duplicate key %q", key)
				}
			}
			keys = append(keys, key)
			if err := scanValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil {
			return err
		}
		if closing != json.Delim('}') {
			return errors.New("expected closing object")
		}
		return nil
	case '[':
		for decoder.More() {
			if err := scanValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil {
			return err
		}
		if closing != json.Delim(']') {
			return errors.New("expected closing array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected delimiter %q", delimiter)
	}
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

// Validate checks the schema and bounds. It also fills the default disk path.
func Validate(cfg *Config) error {
	if cfg == nil {
		return errors.New("policy is nil")
	}
	if cfg.Schema != Schema {
		return fmt.Errorf("policy schema %q, want %q", cfg.Schema, Schema)
	}
	configured := false
	if cfg.Thresholds.Load1PerCPUWarn != nil {
		if err := checkPositive(*cfg.Thresholds.Load1PerCPUWarn, "load1_per_cpu_warn"); err != nil {
			return err
		}
		configured = true
	}
	if cfg.Thresholds.MemoryUsedPctWarn != nil {
		if err := checkPercent(*cfg.Thresholds.MemoryUsedPctWarn, "memory_used_pct_warn"); err != nil {
			return err
		}
		configured = true
	}
	if cfg.Thresholds.DiskUsedPctWarn != nil {
		if err := checkPercent(*cfg.Thresholds.DiskUsedPctWarn, "disk_used_pct_warn"); err != nil {
			return err
		}
		configured = true
	}
	if len(cfg.Thresholds.RequiredProcesses) > 0 {
		seen := make(map[string]struct{}, len(cfg.Thresholds.RequiredProcesses))
		for _, name := range cfg.Thresholds.RequiredProcesses {
			if name == "" || strings.TrimSpace(name) != name || len(name) > 64 || strings.ContainsAny(name, "\x00\r\n") {
				return fmt.Errorf("invalid required process name %q", name)
			}
			if _, duplicate := seen[name]; duplicate {
				return fmt.Errorf("duplicate required process %q", name)
			}
			seen[name] = struct{}{}
		}
		configured = true
	}
	if len(cfg.Thresholds.RequiredPorts) > 0 {
		seen := make(map[int]struct{}, len(cfg.Thresholds.RequiredPorts))
		for _, port := range cfg.Thresholds.RequiredPorts {
			if port < 1 || port > 65535 {
				return fmt.Errorf("required port %d is outside 1..65535", port)
			}
			if _, duplicate := seen[port]; duplicate {
				return fmt.Errorf("duplicate required port %d", port)
			}
			seen[port] = struct{}{}
		}
		configured = true
	}
	if !configured {
		return errors.New("policy has no checks configured")
	}
	if cfg.Thresholds.DiskPath == "" {
		cfg.Thresholds.DiskPath = "/"
	}
	return nil
}

func checkPositive(value float64, name string) error {
	if math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 {
		return fmt.Errorf("%s must be a finite number > 0", name)
	}
	return nil
}

func checkPercent(value float64, name string) error {
	if err := checkPositive(value, name); err != nil {
		return err
	}
	if value > 100 {
		return fmt.Errorf("%s must be <= 100", name)
	}
	return nil
}

// Evaluate compares snapshot metrics against configured thresholds. The
// overall status is unknown if any configured check could not be evaluated,
// otherwise warn if any check is at or above its threshold, otherwise ok.
func Evaluate(cfg *Config, snap metrics.Snapshot, cpuCount int) Result {
	result := Result{Status: StatusOK, Checks: []Check{}}
	if cfg == nil {
		return Result{Status: StatusUnknown, Checks: []Check{{
			Name:   "policy",
			Status: StatusUnknown,
			Detail: "policy is nil",
		}}}
	}
	if cfg.Thresholds.Load1PerCPUWarn != nil {
		threshold := *cfg.Thresholds.Load1PerCPUWarn
		check := Check{Name: "load1_per_cpu", Threshold: threshold}
		switch {
		case snap.Load1 == nil:
			check.Status = StatusUnknown
			check.Detail = "load1 metric unavailable"
		case cpuCount <= 0:
			check.Status = StatusUnknown
			check.Detail = "cpu count unavailable"
		default:
			raw := *snap.Load1 / float64(cpuCount)
			if !finiteNonNegative(raw) || raw > math.MaxFloat64/100 {
				check.Status = StatusUnknown
				check.Detail = "load1 value out of range"
			} else {
				value := round2(raw)
				check.Value = &value
				if value >= threshold {
					check.Status = StatusWarn
				} else {
					check.Status = StatusOK
				}
			}
		}
		result.Checks = append(result.Checks, check)
	}
	if cfg.Thresholds.MemoryUsedPctWarn != nil {
		threshold := *cfg.Thresholds.MemoryUsedPctWarn
		check := Check{Name: "memory_used_pct", Threshold: threshold}
		switch {
		case snap.MemoryUsedPct == nil:
			check.Status = StatusUnknown
			check.Detail = "memory_used_pct metric unavailable"
		case !finiteNonNegative(*snap.MemoryUsedPct):
			check.Status = StatusUnknown
			check.Detail = "memory_used_pct value is not finite and non-negative"
		default:
			value := *snap.MemoryUsedPct
			check.Value = &value
			if value >= threshold {
				check.Status = StatusWarn
			} else {
				check.Status = StatusOK
			}
		}
		result.Checks = append(result.Checks, check)
	}
	if cfg.Thresholds.DiskUsedPctWarn != nil {
		threshold := *cfg.Thresholds.DiskUsedPctWarn
		check := Check{Name: "disk_used_pct", Threshold: threshold}
		switch {
		case snap.DiskUsedPct == nil:
			check.Status = StatusUnknown
			check.Detail = "disk_used_pct metric unavailable"
		case !finiteNonNegative(*snap.DiskUsedPct):
			check.Status = StatusUnknown
			check.Detail = "disk_used_pct value is not finite and non-negative"
		case snap.DiskPath != cfg.Thresholds.DiskPath:
			check.Status = StatusUnknown
			check.Detail = fmt.Sprintf("disk metric path %q does not match policy %q", snap.DiskPath, cfg.Thresholds.DiskPath)
		default:
			value := *snap.DiskUsedPct
			check.Value = &value
			if value >= threshold {
				check.Status = StatusWarn
			} else {
				check.Status = StatusOK
			}
		}
		result.Checks = append(result.Checks, check)
	}

	for _, name := range cfg.Thresholds.RequiredProcesses {
		check := Check{Name: "process:" + name, Threshold: 0}
		if containsString(snap.Processes, name) {
			check.Status = StatusOK
		} else {
			check.Status = StatusWarn
			check.Detail = fmt.Sprintf("process %q is not running", name)
		}
		result.Checks = append(result.Checks, check)
	}
	for _, port := range cfg.Thresholds.RequiredPorts {
		check := Check{Name: "port:" + strconv.Itoa(port), Threshold: 0}
		if containsInt(snap.ListeningPorts, port) {
			check.Status = StatusOK
		} else {
			check.Status = StatusWarn
			check.Detail = fmt.Sprintf("port %d is not listening", port)
		}
		result.Checks = append(result.Checks, check)
	}

	hasWarn := false
	for _, check := range result.Checks {
		switch check.Status {
		case StatusUnknown:
			result.Status = StatusUnknown
			return result
		case StatusWarn:
			hasWarn = true
		}
	}
	if hasWarn {
		result.Status = StatusWarn
	}
	return result
}

func finiteNonNegative(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func round2(value float64) float64 {
	return math.Round(value*100) / 100
}
