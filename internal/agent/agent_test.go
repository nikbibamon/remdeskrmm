package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/protocol"
)

type captureServer struct {
	mu      sync.Mutex
	fail    bool
	badAuth int
	calls   []protocol.Heartbeat
}

func (c *captureServer) handler(t *testing.T, wantToken string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/heartbeat" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			c.mu.Lock()
			c.badAuth++
			c.mu.Unlock()
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		var hb protocol.Heartbeat
		if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		c.calls = append(c.calls, hb)
		fail := c.fail
		c.mu.Unlock()
		if fail {
			http.Error(w, "temporary failure", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schema":"remdeskrmm/heartbeat_ack/v1","accepted":true}`))
	}
}

func (c *captureServer) setFail(v bool) {
	c.mu.Lock()
	c.fail = v
	c.mu.Unlock()
}

func (c *captureServer) reset() {
	c.mu.Lock()
	c.calls = nil
	c.badAuth = 0
	c.mu.Unlock()
}

func (c *captureServer) snapshot() []protocol.Heartbeat {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]protocol.Heartbeat, len(c.calls))
	copy(out, c.calls)
	return out
}

func writePrivate(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeCert(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testCollector() Collector {
	return func() (inventory.Inventory, metrics.Snapshot) {
		return inventory.Inventory{
				Hostname:         "web-1",
				OSName:           "Test Linux",
				Kernel:           "6.8.0-test",
				Arch:             "amd64",
				CPUCount:         4,
				MemoryTotalBytes: u64(1024),
			}, metrics.Snapshot{
				CollectedAt:   "2026-12-30T12:00:00Z",
				Load1:         f64(0.5),
				MemoryUsedPct: f64(25),
				DiskPath:      "/",
				DiskUsedPct:   f64(50),
			}
	}
}

func f64(v float64) *float64 { return &v }
func u64(v uint64) *uint64   { return &v }

func TestRunOnceOverHTTPSAndTLSVerification(t *testing.T) {
	capture := &captureServer{}
	tlsSrv := httptest.NewTLSServer(capture.handler(t, "node-token"))
	defer tlsSrv.Close()
	tokenFile := writePrivate(t, "node-token\n")
	caFile := writeCert(t, tlsSrv.Certificate())

	// Without the CA, TLS verification must fail and the heartbeat is queued.
	queueNoCA := filepath.Join(t.TempDir(), "queue-no-ca.jsonl")
	noCA, err := New(Config{
		ServerURL: tlsSrv.URL,
		NodeID:    "web-1",
		TokenFile: tokenFile,
		QueueFile: queueNoCA,
		Collect:   testCollector(),
	})
	if err != nil {
		t.Fatalf("New no-CA agent: %v", err)
	}
	if err := noCA.RunOnce(context.Background()); err == nil {
		t.Fatal("expected TLS verification error without CA")
	}
	if noCA.QueueLen() != 1 {
		t.Fatalf("queue len = %d, want 1 after failed TLS send", noCA.QueueLen())
	}
	if got := capture.snapshot(); len(got) != 0 {
		t.Fatalf("server calls = %d, want 0", len(got))
	}

	// With the CA, the heartbeat is delivered and authenticated.
	queue := filepath.Join(t.TempDir(), "queue.jsonl")
	a, err := New(Config{
		ServerURL: tlsSrv.URL,
		NodeID:    "web-1",
		TokenFile: tokenFile,
		CAFile:    caFile,
		QueueFile: queue,
		Collect:   testCollector(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	calls := capture.snapshot()
	if len(calls) != 1 {
		t.Fatalf("server calls = %d, want 1", len(calls))
	}
	hb := calls[0]
	if hb.Schema != protocol.HeartbeatSchema || hb.NodeID != "web-1" || hb.Inventory.Kernel != "6.8.0-test" || hb.Metrics.DiskPath != "/" {
		t.Fatalf("heartbeat = %+v", hb)
	}
	if a.QueueLen() != 0 {
		t.Fatalf("queue len = %d, want 0", a.QueueLen())
	}
}

func TestQueueFlushAndBound(t *testing.T) {
	token := "node-token"
	capture := &captureServer{}
	tlsSrv := httptest.NewTLSServer(capture.handler(t, token))
	defer tlsSrv.Close()
	tokenFile := writePrivate(t, token+"\n")
	caFile := writeCert(t, tlsSrv.Certificate())
	queue := filepath.Join(t.TempDir(), "queue.jsonl")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	a, err := New(Config{
		ServerURL: tlsSrv.URL,
		NodeID:    "web-1",
		TokenFile: tokenFile,
		CAFile:    caFile,
		QueueFile: queue,
		MaxQueue:  2,
		Now:       func() time.Time { now = now.Add(time.Second); return now },
		Collect:   testCollector(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	capture.setFail(true)
	for i := 0; i < 3; i++ {
		if err := a.RunOnce(context.Background()); err == nil {
			t.Fatalf("RunOnce %d expected failure", i)
		}
	}
	if a.QueueLen() != 2 {
		t.Fatalf("queue len = %d, want 2 (bounded)", a.QueueLen())
	}
	raw, err := os.ReadFile(queue)
	if err != nil {
		t.Fatalf("read queue: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("queue lines = %d, want 2", len(lines))
	}
	var queued []protocol.Heartbeat
	for _, line := range lines {
		var hb protocol.Heartbeat
		if err := json.Unmarshal([]byte(line), &hb); err != nil {
			t.Fatalf("queue json: %v", err)
		}
		queued = append(queued, hb)
	}
	if queued[0].SentAt >= queued[1].SentAt {
		t.Fatalf("queue timestamps not increasing: %s >= %s", queued[0].SentAt, queued[1].SentAt)
	}
	capture.reset()
	capture.setFail(false)
	if err := a.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce flush: %v", err)
	}
	calls := capture.snapshot()
	if len(calls) != 3 {
		t.Fatalf("flush calls = %d, want 3 (2 queued + current)", len(calls))
	}
	if calls[0].SentAt != queued[0].SentAt || calls[1].SentAt != queued[1].SentAt {
		t.Fatalf("queued order lost: calls=%+v queued=%+v", calls, queued)
	}
	if a.QueueLen() != 0 {
		t.Fatalf("queue len after flush = %d, want 0", a.QueueLen())
	}
	raw, err = os.ReadFile(queue)
	if err != nil {
		t.Fatalf("read queue after flush: %v", err)
	}
	if strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("queue file not cleared: %q", raw)
	}
}

func TestConfigRejectsInsecureServerAndRunInterval(t *testing.T) {
	tokenFile := writePrivate(t, "token\n")
	base := Config{
		ServerURL: "http://example.com",
		NodeID:    "web-1",
		TokenFile: tokenFile,
		QueueFile: filepath.Join(t.TempDir(), "q.jsonl"),
		Collect:   testCollector(),
	}
	if _, err := New(base); err == nil {
		t.Fatal("expected error for http server URL")
	}
	base.ServerURL = "https://example.com"
	base.TokenFile = writePrivate(t, "token\n")
	base.QueueFile = filepath.Join(t.TempDir(), "q.jsonl")
	a, err := New(base)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.Run(context.Background(), 0, nil); err == nil {
		t.Fatal("expected error for zero interval")
	}
}
