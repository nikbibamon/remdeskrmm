package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testProcDir = "../../testdata/proc"
const testOSRelease = "../../testdata/etc/os-release"

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestUnknownCommand(t *testing.T) {
	code, _, stderr := runCLI("nope")
	if code != exitError || stderr == "" {
		t.Fatalf("code=%d stderr=%q, want exit 2 with message", code, stderr)
	}
}

func TestVersionJSON(t *testing.T) {
	code, stdout, stderr := runCLI("version")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("invalid JSON: %v (%q)", err, stdout)
	}
	if out["schema"] != versionSchema {
		t.Fatalf("schema = %v, want %s", out["schema"], versionSchema)
	}
}

func TestInventoryAndMetricsUseFixtures(t *testing.T) {
	code, stdout, stderr := runCLI("inventory", "-proc-dir", testProcDir, "-os-release", testOSRelease)
	if code != exitOK || stderr != "" {
		t.Fatalf("inventory code=%d stderr=%q", code, stderr)
	}
	var inv map[string]any
	if err := json.Unmarshal([]byte(stdout), &inv); err != nil {
		t.Fatalf("inventory JSON: %v", err)
	}
	if inv["schema"] != inventorySchema || inv["os_name"] != "Test Linux 1.0" {
		t.Fatalf("inventory = %v", inv)
	}

	code, stdout, stderr = runCLI("metrics", "-proc-dir", testProcDir, "-disk-path", t.TempDir())
	if code != exitOK || stderr != "" {
		t.Fatalf("metrics code=%d stderr=%q", code, stderr)
	}
	var snap map[string]any
	if err := json.Unmarshal([]byte(stdout), &snap); err != nil {
		t.Fatalf("metrics JSON: %v", err)
	}
	if snap["schema"] != metricsSchema || snap["memory_used_pct"] != float64(50) {
		t.Fatalf("metrics = %v", snap)
	}
}

func TestCheckExitCodes(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		cfg := writeConfig(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":60}}`)
		code, stdout, stderr := runCLI("check", "-config", cfg, "-proc-dir", testProcDir)
		if code != exitOK || stderr != "" {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		var out struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.Status != "ok" {
			t.Fatalf("status=%q err=%v", out.Status, err)
		}
	})
	t.Run("warn", func(t *testing.T) {
		cfg := writeConfig(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":10}}`)
		code, stdout, stderr := runCLI("check", "-config", cfg, "-proc-dir", testProcDir)
		if code != exitWarn || stderr != "" {
			t.Fatalf("code=%d stderr=%q, want 1", code, stderr)
		}
		var out struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.Status != "warn" {
			t.Fatalf("status=%q err=%v", out.Status, err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		cfg := writeConfig(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":10}}`)
		code, stdout, stderr := runCLI("check", "-config", cfg, "-proc-dir", t.TempDir())
		if code != exitError || stderr != "" {
			t.Fatalf("code=%d stderr=%q, want 2", code, stderr)
		}
		var out struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.Status != "unknown" {
			t.Fatalf("status=%q err=%v", out.Status, err)
		}
	})
}

func TestCheckInvalidMetricExitUnknown(t *testing.T) {
	procDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(procDir, "loadavg"), []byte("NaN 0 0\n"), 0o600); err != nil {
		t.Fatalf("write loadavg: %v", err)
	}
	cfg := writeConfig(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"load1_per_cpu_warn":1}}`)
	code, stdout, stderr := runCLI("check", "-config", cfg, "-proc-dir", procDir)
	if code != exitError || stderr != "" {
		t.Fatalf("code=%d stderr=%q, want 2 with JSON output", code, stderr)
	}
	var out struct {
		Status          string   `json:"status"`
		CollectionError []string `json:"collection_errors"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("invalid JSON: %v (%q)", err, stdout)
	}
	if out.Status != "unknown" {
		t.Fatalf("status = %q, want unknown", out.Status)
	}
	if len(out.CollectionError) == 0 {
		t.Fatal("collection_errors is empty")
	}
}

func TestCheckConfigErrors(t *testing.T) {
	if code, _, _ := runCLI("check"); code != exitError {
		t.Fatalf("missing --config code=%d, want 2", code)
	}
	if code, _, _ := runCLI("check", "-config", filepath.Join(t.TempDir(), "missing.json")); code != exitError {
		t.Fatalf("missing file code=%d, want 2", code)
	}
	bad := writeConfig(t, `{"schema":"wrong","thresholds":{"load1_per_cpu_warn":1}}`)
	if code, _, _ := runCLI("check", "-config", bad); code != exitError {
		t.Fatalf("bad schema code=%d, want 2", code)
	}
}

func TestRunOnce(t *testing.T) {
	cfg := writeConfig(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":10}}`)
	code, stdout, stderr := runCLI("run", "-config", cfg, "-proc-dir", testProcDir, "-once")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 1 {
		t.Fatalf("lines = %d, want 1: %q", len(lines), stdout)
	}
	var event map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &event); err != nil {
		t.Fatalf("event JSON: %v", err)
	}
	if event["schema"] != "remdeskrmm/event/v1" || event["event"] != "monitor.tick" || event["status"] != "warn" {
		t.Fatalf("event = %v", event)
	}
}

func TestRunInvalidArgs(t *testing.T) {
	cfg := writeConfig(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":10}}`)
	if code, _, stderr := runCLI("run", "-config", cfg, "-interval", "0s", "-proc-dir", testProcDir); code != exitError || !strings.Contains(stderr, "interval") {
		t.Fatalf("zero interval code=%d stderr=%q", code, stderr)
	}
}
