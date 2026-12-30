package inventory

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCollectFixture(t *testing.T) {
	inv := Collect("../../testdata/proc", "../../testdata/etc/os-release")
	if len(inv.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", inv.Errors)
	}
	if inv.Hostname == "" {
		t.Fatal("hostname is empty")
	}
	if inv.OSName != "Test Linux 1.0" {
		t.Fatalf("OSName = %q, want %q", inv.OSName, "Test Linux 1.0")
	}
	if inv.OSID != "test" {
		t.Fatalf("OSID = %q, want test", inv.OSID)
	}
	if inv.OSVersion != "1.0" {
		t.Fatalf("OSVersion = %q, want 1.0", inv.OSVersion)
	}
	if inv.Kernel != "6.8.0-test" {
		t.Fatalf("Kernel = %q, want 6.8.0-test", inv.Kernel)
	}
	if inv.Arch != runtime.GOARCH {
		t.Fatalf("Arch = %q, want %q", inv.Arch, runtime.GOARCH)
	}
	if inv.CPUCount != runtime.NumCPU() || inv.CPUCount <= 0 {
		t.Fatalf("CPUCount = %d, want %d", inv.CPUCount, runtime.NumCPU())
	}
	if inv.MemoryTotalBytes == nil || *inv.MemoryTotalBytes != 16384000*1024 {
		t.Fatalf("MemoryTotalBytes = %v, want %d", inv.MemoryTotalBytes, 16384000*1024)
	}
}

func TestCollectMissingSources(t *testing.T) {
	inv := Collect(filepath.Join(t.TempDir(), "missing-proc"), filepath.Join(t.TempDir(), "missing-os-release"))
	if len(inv.Errors) < 3 {
		t.Fatalf("errors = %v, want os-release, kernel and meminfo errors", inv.Errors)
	}
	joined := strings.Join(inv.Errors, "\n")
	for _, want := range []string{"os-release", "kernel", "meminfo"} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors do not mention %q: %v", want, inv.Errors)
		}
	}
	if inv.OSName != "" || inv.Kernel != "" || inv.MemoryTotalBytes != nil {
		t.Fatalf("missing fields must stay empty/nil: %+v", inv)
	}
	if inv.Arch != runtime.GOARCH || inv.CPUCount <= 0 {
		t.Fatalf("compile-time fields missing: %+v", inv)
	}
}

func TestReadOSReleaseQuotesAndFallbackName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(path, []byte("# comment\n\nNAME='Quoted Linux'\nID=quoted\n"), 0o600); err != nil {
		t.Fatalf("write os-release: %v", err)
	}
	info, err := readOSRelease(path)
	if err != nil {
		t.Fatalf("readOSRelease: %v", err)
	}
	if info.name != "Quoted Linux" || info.id != "quoted" {
		t.Fatalf("info = %+v, want Quoted Linux/quoted", info)
	}
	empty := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(empty, []byte("# only comments\n"), 0o600); err != nil {
		t.Fatalf("write os-release: %v", err)
	}
	if _, err := readOSRelease(empty); err == nil {
		t.Fatal("expected error for os-release without fields")
	}
}
