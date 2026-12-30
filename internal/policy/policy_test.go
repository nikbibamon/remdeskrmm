package policy

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nikbibamon/remdeskrmm/internal/metrics"
)

func f64(v float64) *float64 { return &v }

func writePolicy(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func allThresholds() *Config {
	cfg := &Config{
		Schema: Schema,
		Thresholds: Thresholds{
			Load1PerCPUWarn:   f64(1.0),
			MemoryUsedPctWarn: f64(80),
			DiskUsedPctWarn:   f64(90),
			DiskPath:          "/",
		},
	}
	return cfg
}

func snapshotWith(load1, memPct, diskPct *float64, diskPath string) metrics.Snapshot {
	snap := metrics.Snapshot{DiskPath: diskPath}
	if load1 != nil {
		snap.Load1 = load1
	}
	if memPct != nil {
		snap.MemoryUsedPct = memPct
	}
	if diskPct != nil {
		snap.DiskUsedPct = diskPct
	}
	return snap
}

func TestLoadExample(t *testing.T) {
	cfg, err := Load("../../examples/policy.json")
	if err != nil {
		t.Fatalf("Load example: %v", err)
	}
	if cfg.Schema != Schema {
		t.Fatalf("schema = %q", cfg.Schema)
	}
	if cfg.Thresholds.Load1PerCPUWarn == nil || *cfg.Thresholds.Load1PerCPUWarn != 1.5 {
		t.Fatalf("load threshold = %v", cfg.Thresholds.Load1PerCPUWarn)
	}
	if cfg.Thresholds.MemoryUsedPctWarn == nil || *cfg.Thresholds.MemoryUsedPctWarn != 85 {
		t.Fatalf("memory threshold = %v", cfg.Thresholds.MemoryUsedPctWarn)
	}
	if cfg.Thresholds.DiskPath != "/" {
		t.Fatalf("disk path = %q", cfg.Thresholds.DiskPath)
	}
}

func TestLoadRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"invalid json":             `{`,
		"wrong schema":             `{"schema":"other","thresholds":{"memory_used_pct_warn":80}}`,
		"no thresholds":            `{"schema":"remdeskrmm/policy/v1","thresholds":{}}`,
		"unknown field":            `{"schema":"remdeskrmm/policy/v1","thresholds":{"load1_per_cpu_warn":1},"extra":true}`,
		"negative load":            `{"schema":"remdeskrmm/policy/v1","thresholds":{"load1_per_cpu_warn":-1}}`,
		"zero memory":              `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":0}}`,
		"memory over 100":          `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":101}}`,
		"disk over 100":            `{"schema":"remdeskrmm/policy/v1","thresholds":{"disk_used_pct_warn":100.1}}`,
		"trailing data":            `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80}} {}`,
		"duplicate threshold":      `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80,"memory_used_pct_warn":10}}`,
		"duplicate threshold null": `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80,"memory_used_pct_warn":null}}`,
		"duplicate root key":       `{"schema":"remdeskrmm/policy/v1","schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80}}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writePolicy(t, content)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestLoadRejectsDuplicateKeyMessage(t *testing.T) {
	path := writePolicy(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80,"memory_used_pct_warn":null}}`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("err = %v, want duplicate key error", err)
	}
}

func TestLoadRejectsCaseInsensitiveDuplicateKey(t *testing.T) {
	path := writePolicy(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80,"MEMORY_USED_PCT_WARN":null}}`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("err = %v, want duplicate key error", err)
	}
}

func TestLoadRejectsUnicodeCaseFoldDuplicateKey(t *testing.T) {
	path := writePolicy(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":80,"memory_u\u017fed_pct_warn":null}}`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("err = %v, want duplicate key error", err)
	}
}

func TestEvaluateLargeLoadAndNonFiniteValuesAreUnknown(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(f64(1e308), f64(math.Inf(1)), f64(math.NaN()), "/")
	res := Evaluate(cfg, snap, 1)
	if res.Status != StatusUnknown {
		t.Fatalf("status = %q, want unknown", res.Status)
	}
	for _, check := range res.Checks {
		if check.Status != StatusUnknown {
			t.Fatalf("check %s status = %q, want unknown", check.Name, check.Status)
		}
		if check.Value != nil {
			t.Fatalf("check %s value = %v, want nil", check.Name, *check.Value)
		}
		if check.Detail == "" {
			t.Fatalf("check %s has empty detail", check.Name)
		}
	}
	raw, err := json.Marshal(res)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("result JSON invalid: err=%v raw=%s", err, raw)
	}
}

func TestValidateDefaultsDiskPath(t *testing.T) {
	cfg := &Config{Schema: Schema, Thresholds: Thresholds{Load1PerCPUWarn: f64(1)}}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Thresholds.DiskPath != "/" {
		t.Fatalf("DiskPath = %q, want /", cfg.Thresholds.DiskPath)
	}
}

func TestEvaluateOK(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(f64(2.0), f64(50), f64(70), "/")
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusOK {
		t.Fatalf("status = %q, want ok", res.Status)
	}
	if len(res.Checks) != 3 {
		t.Fatalf("checks = %d, want 3", len(res.Checks))
	}
	wantNames := []string{"load1_per_cpu", "memory_used_pct", "disk_used_pct"}
	for i, name := range wantNames {
		if res.Checks[i].Name != name {
			t.Fatalf("check[%d].Name = %q, want %q", i, res.Checks[i].Name, name)
		}
		if res.Checks[i].Status != StatusOK {
			t.Fatalf("check[%s].Status = %q, want ok", name, res.Checks[i].Status)
		}
	}
	if res.Checks[0].Value == nil || *res.Checks[0].Value != 0.5 {
		t.Fatalf("load value = %v, want 0.5", res.Checks[0].Value)
	}
}

func TestEvaluateBoundaryIsWarn(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(f64(4.0), f64(80), f64(90), "/")
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusWarn {
		t.Fatalf("status = %q, want warn", res.Status)
	}
	for _, check := range res.Checks {
		if check.Status != StatusWarn {
			t.Fatalf("check %s status = %q, want warn at threshold", check.Name, check.Status)
		}
	}
}

func TestEvaluateUnknownIsNotOK(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(nil, nil, nil, "/")
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusUnknown {
		t.Fatalf("status = %q, want unknown", res.Status)
	}
	for _, check := range res.Checks {
		if check.Status != StatusUnknown {
			t.Fatalf("check %s status = %q, want unknown", check.Name, check.Status)
		}
		if check.Value != nil || check.Detail == "" {
			t.Fatalf("unknown check %s must have nil value and detail: %+v", check.Name, check)
		}
	}
}

func TestEvaluateUnknownPrecedenceOverWarn(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(f64(4.0), nil, f64(95), "/")
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusUnknown {
		t.Fatalf("status = %q, want unknown", res.Status)
	}
}

func TestEvaluateCPUCountUnavailable(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(f64(1.0), f64(50), f64(70), "/")
	res := Evaluate(cfg, snap, 0)
	if res.Status != StatusUnknown {
		t.Fatalf("status = %q, want unknown", res.Status)
	}
	if res.Checks[0].Status != StatusUnknown || !strings.Contains(res.Checks[0].Detail, "cpu count") {
		t.Fatalf("load check = %+v, want cpu count unknown", res.Checks[0])
	}
}

func TestEvaluateDiskPathMismatch(t *testing.T) {
	cfg := allThresholds()
	snap := snapshotWith(f64(1.0), f64(50), f64(70), "/tmp/other")
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusUnknown {
		t.Fatalf("status = %q, want unknown", res.Status)
	}
	disk := res.Checks[2]
	if disk.Status != StatusUnknown || !strings.Contains(disk.Detail, "does not match") {
		t.Fatalf("disk check = %+v, want path mismatch unknown", disk)
	}
}

func TestEvaluatePartialConfigAndNil(t *testing.T) {
	cfg := &Config{Schema: Schema, Thresholds: Thresholds{MemoryUsedPctWarn: f64(80), DiskPath: "/"}}
	snap := snapshotWith(nil, f64(50), nil, "/")
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusOK || len(res.Checks) != 1 || res.Checks[0].Name != "memory_used_pct" {
		t.Fatalf("partial result = %+v", res)
	}
	nilRes := Evaluate(nil, snap, 4)
	if nilRes.Status != StatusUnknown || len(nilRes.Checks) != 1 {
		t.Fatalf("nil config result = %+v", nilRes)
	}
}

func TestEvaluateRequiredProcessesAndPorts(t *testing.T) {
	cfg, err := Load(writePolicy(t, `{"schema":"remdeskrmm/policy/v1","thresholds":{"required_processes":["nginx","sshd"],"required_ports":[443,8080]}}`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	snap := snapshotWith(nil, nil, nil, "/")
	snap.Processes = []string{"nginx", "sshd"}
	snap.ListeningPorts = []int{443, 8080}
	res := Evaluate(cfg, snap, 4)
	if res.Status != StatusOK || len(res.Checks) != 4 {
		t.Fatalf("all checks ok result = %+v", res)
	}
	if res.Checks[0].Name != "process:nginx" || res.Checks[2].Name != "port:443" {
		t.Fatalf("check names = %+v", res.Checks)
	}

	snap.Processes = []string{"nginx"}
	snap.ListeningPorts = []int{443}
	res = Evaluate(cfg, snap, 4)
	if res.Status != StatusWarn {
		t.Fatalf("missing process status = %q, want warn", res.Status)
	}
	if res.Checks[1].Status != StatusWarn || !strings.Contains(res.Checks[1].Detail, "not running") {
		t.Fatalf("missing process check = %+v", res.Checks[1])
	}
	if res.Checks[3].Status != StatusWarn || !strings.Contains(res.Checks[3].Detail, "not listening") {
		t.Fatalf("missing port check = %+v", res.Checks[3])
	}
}

func TestLoadRejectsInvalidRequiredChecks(t *testing.T) {
	cases := []string{
		`{"schema":"remdeskrmm/policy/v1","thresholds":{"required_processes":[""]}}`,
		`{"schema":"remdeskrmm/policy/v1","thresholds":{"required_processes":[" nginx"]}}`,
		`{"schema":"remdeskrmm/policy/v1","thresholds":{"required_processes":["nginx","nginx"]}}`,
		`{"schema":"remdeskrmm/policy/v1","thresholds":{"required_ports":[0]}}`,
		`{"schema":"remdeskrmm/policy/v1","thresholds":{"required_ports":[65536]}}`,
		`{"schema":"remdeskrmm/policy/v1","thresholds":{"required_ports":[443,443]}}`,
	}
	for _, raw := range cases {
		if _, err := Load(writePolicy(t, raw)); err == nil {
			t.Errorf("Load accepted invalid required checks: %s", raw)
		}
	}
}

func TestEvaluateRoundsLoad(t *testing.T) {
	cfg := &Config{Schema: Schema, Thresholds: Thresholds{Load1PerCPUWarn: f64(0.33), DiskPath: "/"}}
	snap := snapshotWith(f64(1.0), nil, nil, "/")
	res := Evaluate(cfg, snap, 3)
	if res.Checks[0].Value == nil || *res.Checks[0].Value != 0.33 {
		t.Fatalf("rounded load = %v, want 0.33", res.Checks[0].Value)
	}
	if res.Status != StatusWarn {
		t.Fatalf("status = %q, want warn at equal rounded value", res.Status)
	}
}
