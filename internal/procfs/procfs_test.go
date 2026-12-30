package procfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write test file: %v", err)
	}
	return path
}

func TestReadLoadavgFixture(t *testing.T) {
	load1, load5, load15, err := ReadLoadavg(filepath.Join("..", "..", "testdata", "proc", "loadavg"))
	if err != nil {
		t.Fatalf("ReadLoadavg: %v", err)
	}
	if load1 != 0.50 || load5 != 0.25 || load15 != 0.10 {
		t.Fatalf("load = %v %v %v, want 0.50 0.25 0.10", load1, load5, load15)
	}
}

func TestReadLoadavgRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"short":    "1.0 2.0\n",
		"not num":  "abc 2.0 3.0\n",
		"nan":      "NaN 0 0\n",
		"inf":      "+Inf 0 0\n",
		"negative": "-1 0 0\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeTestFile(t, "loadavg", content)
			if _, _, _, err := ReadLoadavg(path); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, _, _, err := ReadLoadavg(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing loadavg")
	}
}

func TestReadUptimeFixture(t *testing.T) {
	seconds, err := ReadUptime(filepath.Join("..", "..", "testdata", "proc", "uptime"))
	if err != nil {
		t.Fatalf("ReadUptime: %v", err)
	}
	if seconds != 12345.67 {
		t.Fatalf("uptime = %v, want 12345.67", seconds)
	}
	empty := writeTestFile(t, "uptime", "\n")
	if _, err := ReadUptime(empty); err == nil {
		t.Fatal("expected error for empty uptime")
	}
	for name, content := range map[string]string{
		"nan":      "NaN 0\n",
		"inf":      "+Inf 0\n",
		"negative": "-1 0\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeTestFile(t, "uptime", content)
			if _, err := ReadUptime(path); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestReadMeminfoFixture(t *testing.T) {
	values, err := ReadMeminfo(filepath.Join("..", "..", "testdata", "proc", "meminfo"))
	if err != nil {
		t.Fatalf("ReadMeminfo: %v", err)
	}
	if got := values["MemTotal"]; got != 16384000*1024 {
		t.Fatalf("MemTotal = %d, want %d", got, 16384000*1024)
	}
	if got := values["MemAvailable"]; got != 8192000*1024 {
		t.Fatalf("MemAvailable = %d, want %d", got, 8192000*1024)
	}
	if got := values["HugePages_Total"]; got != 0 {
		t.Fatalf("HugePages_Total = %d, want 0", got)
	}
}

func TestReadMeminfoRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"missing value": "MemTotal:\n",
		"not a number":  "MemTotal: abc kB\n",
		"missing unit":  "MemTotal: 1024\n",
		"unknown unit":  "MemTotal: 1024 MB\n",
		"overflow":      "MemTotal: 18446744073709551615 kB\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeTestFile(t, "meminfo", content)
			if _, err := ReadMeminfo(path); err == nil || !strings.Contains(err.Error(), "meminfo line 1") {
				t.Fatalf("err = %v, want meminfo line error", err)
			}
		})
	}
}
