package metrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testProcDir = "../../testdata/proc"

func TestCollectFixture(t *testing.T) {
	diskPath := t.TempDir()
	snap := Collect(testProcDir, diskPath)
	if len(snap.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", snap.Errors)
	}
	if snap.CollectedAt == "" {
		t.Fatal("CollectedAt is empty")
	}
	if snap.Load1 == nil || *snap.Load1 != 0.50 {
		t.Fatalf("Load1 = %v, want 0.50", snap.Load1)
	}
	if snap.Load5 == nil || *snap.Load5 != 0.25 {
		t.Fatalf("Load5 = %v, want 0.25", snap.Load5)
	}
	if snap.Load15 == nil || *snap.Load15 != 0.10 {
		t.Fatalf("Load15 = %v, want 0.10", snap.Load15)
	}
	if snap.UptimeSeconds == nil || *snap.UptimeSeconds != 12345.67 {
		t.Fatalf("UptimeSeconds = %v, want 12345.67", snap.UptimeSeconds)
	}
	if snap.MemoryTotalBytes == nil || *snap.MemoryTotalBytes != 16384000*1024 {
		t.Fatalf("MemoryTotalBytes = %v, want %d", snap.MemoryTotalBytes, 16384000*1024)
	}
	if snap.MemoryAvailableBytes == nil || *snap.MemoryAvailableBytes != 8192000*1024 {
		t.Fatalf("MemoryAvailableBytes = %v, want %d", snap.MemoryAvailableBytes, 8192000*1024)
	}
	if snap.MemoryUsedPct == nil || *snap.MemoryUsedPct != 50 {
		t.Fatalf("MemoryUsedPct = %v, want 50", snap.MemoryUsedPct)
	}
	if snap.DiskPath != diskPath {
		t.Fatalf("DiskPath = %q, want %q", snap.DiskPath, diskPath)
	}
	if snap.DiskTotalBytes == nil || *snap.DiskTotalBytes == 0 {
		t.Fatalf("DiskTotalBytes = %v, want positive", snap.DiskTotalBytes)
	}
	if snap.DiskUsedBytes == nil || *snap.DiskUsedBytes > *snap.DiskTotalBytes {
		t.Fatalf("DiskUsedBytes = %v, want <= total %d", snap.DiskUsedBytes, *snap.DiskTotalBytes)
	}
	if snap.DiskUsedPct == nil {
		t.Fatal("DiskUsedPct is nil")
	}
}

func TestCollectMissingSourcesAreNilNotZero(t *testing.T) {
	missingProc := filepath.Join(t.TempDir(), "missing-proc")
	missingDisk := filepath.Join(t.TempDir(), "missing-disk")
	snap := Collect(missingProc, missingDisk)
	if len(snap.Errors) < 4 {
		t.Fatalf("errors = %v, want loadavg, uptime, meminfo and disk errors", snap.Errors)
	}
	joined := strings.Join(snap.Errors, "\n")
	for _, want := range []string{"loadavg", "uptime", "meminfo", "disk"} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors do not mention %q: %v", want, snap.Errors)
		}
	}
	if snap.Load1 != nil || snap.UptimeSeconds != nil || snap.MemoryTotalBytes != nil ||
		snap.MemoryAvailableBytes != nil || snap.MemoryUsedPct != nil ||
		snap.DiskTotalBytes != nil || snap.DiskUsedPct != nil {
		t.Fatalf("unavailable metrics must stay nil: %+v", snap)
	}
}

func TestCollectMissingMemAvailable(t *testing.T) {
	procDir := t.TempDir()
	writeFile(t, filepath.Join(procDir, "meminfo"), "MemTotal: 1024 kB\n")
	snap := Collect(procDir, t.TempDir())
	if snap.MemoryTotalBytes == nil || *snap.MemoryTotalBytes != 1024*1024 {
		t.Fatalf("MemoryTotalBytes = %v, want %d", snap.MemoryTotalBytes, 1024*1024)
	}
	if snap.MemoryAvailableBytes != nil || snap.MemoryUsedPct != nil {
		t.Fatalf("missing MemAvailable must not produce values: %+v", snap)
	}
	if !contains(snap.Errors, "MemAvailable missing") {
		t.Fatalf("errors = %v, want MemAvailable missing", snap.Errors)
	}
}

func TestCollectAvailableAboveTotal(t *testing.T) {
	procDir := t.TempDir()
	writeFile(t, filepath.Join(procDir, "meminfo"), "MemTotal: 100 kB\nMemAvailable: 200 kB\n")
	snap := Collect(procDir, t.TempDir())
	if snap.MemoryUsedPct != nil {
		t.Fatalf("MemoryUsedPct = %v, want nil", *snap.MemoryUsedPct)
	}
	if !contains(snap.Errors, "exceeds MemTotal") {
		t.Fatalf("errors = %v, want exceeds MemTotal", snap.Errors)
	}
}

func TestCollectInvalidValuesBecomeErrorsAndNull(t *testing.T) {
	procDir := t.TempDir()
	writeFile(t, filepath.Join(procDir, "loadavg"), "NaN 0 0\n")
	writeFile(t, filepath.Join(procDir, "uptime"), "-1 0\n")
	writeFile(t, filepath.Join(procDir, "meminfo"), "MemTotal: 1024\nMemAvailable: 512 kB\n")
	snap := Collect(procDir, t.TempDir())
	if snap.Load1 != nil || snap.UptimeSeconds != nil || snap.MemoryUsedPct != nil {
		t.Fatalf("invalid values must stay nil: %+v", snap)
	}
	joined := strings.Join(snap.Errors, "\n")
	for _, want := range []string{"loadavg", "uptime", "meminfo"} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors do not mention %q: %v", want, snap.Errors)
		}
	}
	raw, err := json.Marshal(snap)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("snapshot JSON invalid: err=%v raw=%s", err, raw)
	}
}

func TestCollectEmptyPaths(t *testing.T) {
	snap := Collect("", "")
	if len(snap.Errors) != 2 {
		t.Fatalf("errors = %v, want empty proc/disk path errors", snap.Errors)
	}
	if !contains(snap.Errors, "proc dir is empty") || !contains(snap.Errors, "disk path is empty") {
		t.Fatalf("errors = %v", snap.Errors)
	}
}

func TestCollectProcessesAndListeningPorts(t *testing.T) {
	procDir := t.TempDir()
	writeFile(t, filepath.Join(procDir, "loadavg"), "0.10 0.20 0.30 1/100 123\n")
	writeFile(t, filepath.Join(procDir, "uptime"), "100.0 50.0\n")
	writeFile(t, filepath.Join(procDir, "meminfo"), "MemTotal: 1000 kB\nMemAvailable: 500 kB\n")
	writeFile(t, filepath.Join(procDir, "123", "comm"), "nginx\n")
	writeFile(t, filepath.Join(procDir, "456", "comm"), "sshd\n")
	writeFile(t, filepath.Join(procDir, "not-a-pid", "comm"), "ignored\n")
	writeFile(t, filepath.Join(procDir, "net", "tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 0 10 0\n"+
			"   1: 0100007F:0016 00000000:0000 08 00000000:00000000 00:00000000 00000000 0 0 0 10 0\n"+
			"   malformed\n")
	writeFile(t, filepath.Join(procDir, "net", "tcp6"),
		"  sl  local_address                         remote_address                        st\n"+
			"   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A\n")
	snap := Collect(procDir, t.TempDir())
	if len(snap.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", snap.Errors)
	}
	if strings.Join(snap.Processes, ",") != "nginx,sshd" {
		t.Fatalf("processes = %v, want [nginx sshd]", snap.Processes)
	}
	if len(snap.ListeningPorts) != 2 || snap.ListeningPorts[0] != 80 || snap.ListeningPorts[1] != 8080 {
		t.Fatalf("listening ports = %v, want [80 8080]", snap.ListeningPorts)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}
	return false
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
