package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
	"github.com/nikbibamon/remdeskrmm/internal/protocol"
	"github.com/nikbibamon/remdeskrmm/internal/secretfile"
)

const (
	defaultMaxQueue = 100
	requestTimeout  = 10 * time.Second
	maxResponseSize = 1 << 16
)

// Collector returns one inventory and metrics snapshot.
type Collector func() (inventory.Inventory, metrics.Snapshot)

// Config configures the heartbeat agent.
type Config struct {
	ServerURL string
	NodeID    string
	TokenFile string
	CAFile    string
	QueueFile string
	MaxQueue  int
	Now       func() time.Time
	Collect   Collector
	// CollectPatches is optional. When nil, heartbeats omit the read-only
	// patch summary (older agents remain compatible).
	CollectPatches func() patchinv.Summary
}

// Agent sends heartbeats to the control plane over HTTPS and keeps a bounded
// local queue when the control plane is unreachable.
type Agent struct {
	baseURL        string
	nodeID         string
	tokenFile      string
	queueFile      string
	maxQueue       int
	now            func() time.Time
	collect        Collector
	collectPatches func() patchinv.Summary
	client         *http.Client

	mu    sync.Mutex
	queue []protocol.Heartbeat
}

// New validates configuration, TLS material and any existing queue file.
func New(cfg Config) (*Agent, error) {
	parsed, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return nil, fmt.Errorf("parse server url: %w", err)
	}
	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("server url scheme %q is not allowed; https is required", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("server url has no host")
	}
	if parsed.User != nil {
		return nil, errors.New("server url must not contain user information")
	}
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("node id is required")
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("token file is required")
	}
	if _, err := secretfile.Read(cfg.TokenFile); err != nil {
		return nil, err
	}
	if cfg.QueueFile == "" {
		return nil, errors.New("queue file is required")
	}
	maxQueue := cfg.MaxQueue
	if maxQueue == 0 {
		maxQueue = defaultMaxQueue
	}
	if maxQueue < 0 {
		return nil, errors.New("max queue must be positive")
	}
	if cfg.Collect == nil {
		return nil, errors.New("collector is required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read ca file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca file contains no PEM certificates")
		}
		tlsConfig.RootCAs = pool
	}
	a := &Agent{
		baseURL:        strings.TrimRight(parsed.String(), "/"),
		nodeID:         cfg.NodeID,
		tokenFile:      cfg.TokenFile,
		queueFile:      cfg.QueueFile,
		maxQueue:       maxQueue,
		now:            now,
		collect:        cfg.Collect,
		collectPatches: cfg.CollectPatches,
		client:         &http.Client{Timeout: requestTimeout, Transport: &http.Transport{TLSClientConfig: tlsConfig}},
	}
	if err := a.loadQueue(); err != nil {
		return nil, err
	}
	return a, nil
}

// QueueLen returns the number of queued heartbeats.
func (a *Agent) QueueLen() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.queue)
}

// RunOnce collects one snapshot, flushes queued heartbeats first and then
// sends the current heartbeat. On delivery failure the current heartbeat is
// appended to the bounded queue and the error is returned.
func (a *Agent) RunOnce(ctx context.Context) error {
	token, err := secretfile.Read(a.tokenFile)
	if err != nil {
		return err
	}
	inv, snap := a.collect()
	var patches *patchinv.Summary
	if a.collectPatches != nil {
		summary := a.collectPatches()
		patches = &summary
	}
	current := protocol.Heartbeat{
		Schema:    protocol.HeartbeatSchema,
		NodeID:    a.nodeID,
		SentAt:    a.now().UTC().Format(time.RFC3339Nano),
		Inventory: inv,
		Metrics:   snap,
		Patches:   patches,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	dirty := len(a.queue) > 0
	for len(a.queue) > 0 {
		if err := a.post(ctx, token, a.queue[0]); err != nil {
			a.enqueueLocked(current)
			if saveErr := a.saveQueueLocked(); saveErr != nil {
				return fmt.Errorf("%v; save queue: %w", err, saveErr)
			}
			return err
		}
		a.queue = a.queue[1:]
		dirty = true
	}
	if err := a.post(ctx, token, current); err != nil {
		a.enqueueLocked(current)
		if saveErr := a.saveQueueLocked(); saveErr != nil {
			return fmt.Errorf("%v; save queue: %w", err, saveErr)
		}
		return err
	}
	if dirty {
		if err := a.saveQueueLocked(); err != nil {
			return fmt.Errorf("save queue: %w", err)
		}
	}
	return nil
}

// Run ticks immediately and then every interval until ctx is cancelled.
func (a *Agent) Run(ctx context.Context, interval time.Duration, onError func(error)) error {
	if interval <= 0 {
		return fmt.Errorf("interval must be positive, got %s", interval)
	}
	tick := func() {
		if err := a.RunOnce(ctx); err != nil && onError != nil {
			onError(err)
		}
	}
	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			tick()
		}
	}
}

func (a *Agent) post(ctx context.Context, token string, hb protocol.Heartbeat) error {
	body, err := json.Marshal(hb)
	if err != nil {
		return fmt.Errorf("encode heartbeat: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/api/v1/heartbeat", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "remdeskrmm-agent/v0.1")
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("send heartbeat: %w", err)
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message := strings.TrimSpace(string(responseBody))
		if len(message) > 300 {
			message = message[:300]
		}
		if message == "" {
			return fmt.Errorf("control plane returned HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("control plane returned HTTP %d: %s", resp.StatusCode, message)
	}
	return nil
}

func (a *Agent) enqueueLocked(hb protocol.Heartbeat) {
	if len(a.queue) >= a.maxQueue {
		drop := len(a.queue) - a.maxQueue + 1
		a.queue = append(a.queue[:0], a.queue[drop:]...)
	}
	a.queue = append(a.queue, hb)
}

func (a *Agent) loadQueue() error {
	raw, err := os.ReadFile(a.queueFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read queue: %w", err)
	}
	lines := strings.Split(string(raw), "\n")
	queue := make([]protocol.Heartbeat, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var hb protocol.Heartbeat
		if err := json.Unmarshal([]byte(line), &hb); err != nil {
			return fmt.Errorf("parse queue entry: %w", err)
		}
		queue = append(queue, hb)
	}
	if len(queue) > a.maxQueue {
		queue = queue[len(queue)-a.maxQueue:]
	}
	a.queue = queue
	return nil
}

func (a *Agent) saveQueueLocked() error {
	dir := filepath.Dir(a.queueFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create queue dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".queue-*")
	if err != nil {
		return fmt.Errorf("create queue temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	for _, hb := range a.queue {
		line, err := json.Marshal(hb)
		if err != nil {
			cleanup()
			return err
		}
		if _, err := tmp.Write(append(line, '\n')); err != nil {
			cleanup()
			return fmt.Errorf("write queue: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync queue: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close queue: %w", err)
	}
	if err := os.Rename(tmpName, a.queueFile); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace queue: %w", err)
	}
	return nil
}
