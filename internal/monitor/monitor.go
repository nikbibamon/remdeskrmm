// Package monitor periodically collects metrics, evaluates thresholds, and
// writes one JSON event per tick to an io.Writer.
package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/policy"
)

const EventSchema = "remdeskrmm/event/v1"

// Collector returns one metrics snapshot.
type Collector func() metrics.Snapshot

// Monitor composes collection and policy evaluation.
type Monitor struct {
	cfg      *policy.Config
	collect  Collector
	now      func() time.Time
	cpuCount int
}

// Event is one JSONL line emitted by Run or Tick.
type Event struct {
	Schema  string           `json:"schema"`
	Event   string           `json:"event"`
	Time    string           `json:"ts"`
	Status  string           `json:"status"`
	Metrics metrics.Snapshot `json:"metrics"`
	Checks  []policy.Check   `json:"checks"`
}

// New constructs a monitor. A nil now defaults to time.Now.
func New(cfg *policy.Config, collect Collector, now func() time.Time, cpuCount int) *Monitor {
	if now == nil {
		now = time.Now
	}
	return &Monitor{cfg: cfg, collect: collect, now: now, cpuCount: cpuCount}
}

// Tick collects one snapshot and returns the corresponding event.
func (m *Monitor) Tick() Event {
	snapshot := m.collect()
	result := policy.Evaluate(m.cfg, snapshot, m.cpuCount)
	return Event{
		Schema:  EventSchema,
		Event:   "monitor.tick",
		Time:    m.now().UTC().Format(time.RFC3339Nano),
		Status:  result.Status,
		Metrics: snapshot,
		Checks:  result.Checks,
	}
}

// Run emits one tick immediately and then one per interval until ctx is
// cancelled. Each event is written as one JSON line.
func (m *Monitor) Run(ctx context.Context, interval time.Duration, out io.Writer) error {
	if interval <= 0 {
		return fmt.Errorf("interval must be positive, got %s", interval)
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(m.Tick()); err != nil {
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := encoder.Encode(m.Tick()); err != nil {
				return err
			}
		}
	}
}
