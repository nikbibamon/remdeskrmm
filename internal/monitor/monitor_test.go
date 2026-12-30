package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/policy"
)

func f64(v float64) *float64 { return &v }

func memoryConfig(t *testing.T, threshold float64) *policy.Config {
	t.Helper()
	cfg := &policy.Config{
		Schema: policy.Schema,
		Thresholds: policy.Thresholds{
			MemoryUsedPctWarn: f64(threshold),
			DiskPath:          "/",
		},
	}
	if err := policy.Validate(cfg); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return cfg
}

func fixedNow() time.Time {
	return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
}

func TestTick(t *testing.T) {
	cfg := memoryConfig(t, 80)
	m := New(cfg, func() metrics.Snapshot {
		return metrics.Snapshot{MemoryUsedPct: f64(85)}
	}, fixedNow, 4)
	event := m.Tick()
	if event.Schema != EventSchema || event.Event != "monitor.tick" {
		t.Fatalf("event metadata = %+v", event)
	}
	if event.Time != "2026-12-30T12:00:00Z" {
		t.Fatalf("Time = %q", event.Time)
	}
	if event.Status != policy.StatusWarn {
		t.Fatalf("Status = %q, want warn", event.Status)
	}
	if len(event.Checks) != 1 || event.Checks[0].Name != "memory_used_pct" {
		t.Fatalf("Checks = %+v", event.Checks)
	}
	if event.Metrics.MemoryUsedPct == nil || *event.Metrics.MemoryUsedPct != 85 {
		t.Fatalf("Metrics = %+v", event.Metrics)
	}
}

func TestTickUnknown(t *testing.T) {
	cfg := memoryConfig(t, 80)
	m := New(cfg, func() metrics.Snapshot { return metrics.Snapshot{} }, fixedNow, 4)
	event := m.Tick()
	if event.Status != policy.StatusUnknown {
		t.Fatalf("Status = %q, want unknown", event.Status)
	}
	if event.Checks[0].Status != policy.StatusUnknown || event.Checks[0].Detail == "" {
		t.Fatalf("check = %+v, want unknown with detail", event.Checks[0])
	}
}

func TestRunEmitsJSONLines(t *testing.T) {
	cfg := memoryConfig(t, 80)
	m := New(cfg, func() metrics.Snapshot {
		return metrics.Snapshot{MemoryUsedPct: f64(10)}
	}, fixedNow, 4)
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Millisecond)
	defer cancel()
	if err := m.Run(ctx, 10*time.Millisecond, &buf); err != nil {
		t.Fatalf("Run: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatalf("no events emitted: %q", buf.String())
	}
	for i, line := range lines {
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("line %d is not valid JSON: %v (%q)", i, err, line)
		}
		if event.Schema != EventSchema || event.Status != policy.StatusOK {
			t.Fatalf("line %d event = %+v", i, event)
		}
	}
}

func TestRunRejectsInvalidInterval(t *testing.T) {
	cfg := memoryConfig(t, 80)
	calls := 0
	m := New(cfg, func() metrics.Snapshot {
		calls++
		return metrics.Snapshot{MemoryUsedPct: f64(10)}
	}, fixedNow, 4)
	var buf bytes.Buffer
	if err := m.Run(context.Background(), 0, &buf); err == nil {
		t.Fatal("expected error for zero interval")
	}
	if buf.Len() != 0 || calls != 0 {
		t.Fatalf("Run wrote output or collected on invalid interval: calls=%d buf=%q", calls, buf.String())
	}
}
