package controlplane

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/auditlog"
	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/protocol"
)

const testPolicy = `{"schema":"remdeskrmm/policy/v1","thresholds":{"memory_used_pct_warn":50,"disk_used_pct_warn":90,"disk_path":"/"}}`

func f64(v float64) *float64 { return &v }
func u64(v uint64) *uint64   { return &v }

func writePrivate(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type testEnv struct {
	server *Server
	http   *httptest.Server
	now    time.Time
	state  string
	admin  string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	adminFile := writePrivate(t, "admin-token", "admin-secret\n")
	policyFile := writePrivate(t, "policy.json", testPolicy)
	stateDir := filepath.Join(t.TempDir(), "state")
	env := &testEnv{
		now:   time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		state: stateDir,
		admin: "admin-secret",
	}
	srv, err := New(Config{
		AdminTokenFile: adminFile,
		PolicyPath:     policyFile,
		StateDir:       stateDir,
		OfflineAfter:   90 * time.Second,
		Now:            func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env.server = srv
	env.http = httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		env.http.Close()
		_ = srv.Close()
	})
	return env
}

func (e *testEnv) request(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.http.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func createNode(t *testing.T, e *testEnv, id string) string {
	t.Helper()
	status, raw := e.request(t, http.MethodPost, "/api/v1/nodes", e.admin, map[string]any{
		"id": id, "name": id + " host", "labels": map[string]string{"env": "test"},
	})
	if status != http.StatusCreated {
		t.Fatalf("create node status=%d body=%s", status, raw)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		t.Fatalf("create node token missing: err=%v body=%s", err, raw)
	}
	return out.Token
}

func heartbeat(nodeID string, at time.Time, mem, disk, load *float64, kernel string) protocol.Heartbeat {
	return protocol.Heartbeat{
		Schema: protocol.HeartbeatSchema,
		NodeID: nodeID,
		SentAt: at.Format(time.RFC3339Nano),
		Inventory: inventory.Inventory{
			Hostname:         nodeID,
			OSName:           "Test Linux",
			Kernel:           kernel,
			Arch:             "amd64",
			CPUCount:         4,
			MemoryTotalBytes: u64(1024),
		},
		Metrics: metrics.Snapshot{
			CollectedAt:   at.Format(time.RFC3339Nano),
			Load1:         load,
			MemoryUsedPct: mem,
			DiskPath:      "/",
			DiskUsedPct:   disk,
		},
	}
}

func TestNodeLifecycleTokensAndPersistence(t *testing.T) {
	e := newTestEnv(t)
	if status, _ := e.request(t, http.MethodGet, "/api/v1/nodes", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("list without token status=%d, want 401", status)
	}
	token := createNode(t, e, "web-1")
	if status, _ := e.request(t, http.MethodPost, "/api/v1/nodes", e.admin, map[string]any{"id": "web-1"}); status != http.StatusConflict {
		t.Fatalf("duplicate node status=%d, want 409", status)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/nodes", e.admin, map[string]any{"id": "bad id"}); status != http.StatusBadRequest {
		t.Fatalf("bad node id status=%d, want 400", status)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/heartbeat", "", heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")); status != http.StatusUnauthorized {
		t.Fatalf("heartbeat without token status=%d, want 401", status)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/heartbeat", "wrong-token", heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")); status != http.StatusUnauthorized {
		t.Fatalf("heartbeat wrong token status=%d, want 401", status)
	}
	status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1"))
	if status != http.StatusAccepted {
		t.Fatalf("heartbeat status=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/nodes", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("list status=%d body=%s", status, raw)
	}
	if strings.Contains(string(raw), "token_hash") {
		t.Fatalf("list response leaked token_hash: %s", raw)
	}
	var listed struct {
		Nodes []NodeView `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil || len(listed.Nodes) != 1 {
		t.Fatalf("list parse: err=%v body=%s", err, raw)
	}
	if listed.Nodes[0].Status != "online" {
		t.Fatalf("node status = %s, want online", listed.Nodes[0].Status)
	}
	e.now = e.now.Add(2 * time.Minute)
	status, raw = e.request(t, http.MethodGet, "/api/v1/nodes/web-1", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("get node status=%d body=%s", status, raw)
	}
	var detail struct {
		Node NodeView `json:"node"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil || detail.Node.Status != "offline" {
		t.Fatalf("offline status parse: err=%v body=%s", err, raw)
	}
	status, raw = e.request(t, http.MethodPost, "/api/v1/nodes/web-1/rotate-token", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("rotate status=%d body=%s", status, raw)
	}
	var rotated struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &rotated); err != nil || rotated.Token == "" || rotated.Token == token {
		t.Fatalf("rotated token invalid: %s", raw)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")); status != http.StatusUnauthorized {
		t.Fatalf("old token after rotate status=%d, want 401", status)
	}
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", rotated.Token, heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")); status != http.StatusAccepted {
		t.Fatalf("new token heartbeat status=%d body=%s", status, raw)
	}
	if status, raw := e.request(t, http.MethodDelete, "/api/v1/nodes/web-1/token", e.admin, nil); status != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", status, raw)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/heartbeat", rotated.Token, heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")); status != http.StatusUnauthorized {
		t.Fatalf("revoked token heartbeat status=%d, want 401", status)
	}
	// Persisted state survives a new Server instance.
	policyFile := writePrivate(t, "policy2.json", testPolicy)
	reloaded, err := New(Config{
		AdminTokenFile: writePrivate(t, "admin2", "admin-secret\n"),
		PolicyPath:     policyFile,
		StateDir:       e.state,
		Now:            func() time.Time { return e.now },
	})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	defer reloaded.Close()
	status, raw = e.requestReloaded(t, reloaded, http.MethodGet, "/api/v1/nodes", e.admin, nil)
	if status != http.StatusOK || !strings.Contains(string(raw), `"id":"web-1"`) {
		t.Fatalf("reloaded state status=%d body=%s", status, raw)
	}
}

func (e *testEnv) requestReloaded(t *testing.T, srv *Server, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	http.Handler(srv.Handler()).ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func TestAlertsAckAndInventoryDiff(t *testing.T) {
	e := newTestEnv(t)
	token := createNode(t, e, "web-1")
	status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, heartbeat("web-1", e.now, f64(60), f64(10), f64(0.1), "k1"))
	if status != http.StatusAccepted {
		t.Fatalf("heartbeat1 status=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/alerts?status=firing", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("alerts status=%d body=%s", status, raw)
	}
	var alerts struct {
		Alerts []Alert `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &alerts); err != nil || len(alerts.Alerts) != 1 {
		t.Fatalf("firing alerts parse: err=%v body=%s", err, raw)
	}
	alert := alerts.Alerts[0]
	if alert.NodeID != "web-1" || alert.Check != "memory_used_pct" || alert.Value == nil || *alert.Value != 60 || alert.Threshold != 50 {
		t.Fatalf("alert = %+v", alert)
	}
	status, raw = e.request(t, http.MethodPost, "/api/v1/alerts/"+alert.ID+"/ack", e.admin, map[string]string{"actor": "reviewer"})
	if status != http.StatusOK {
		t.Fatalf("ack status=%d body=%s", status, raw)
	}
	var acked Alert
	if err := json.Unmarshal(raw, &acked); err != nil || acked.AckedBy != "reviewer" || acked.AckedAt == "" {
		t.Fatalf("acked alert invalid: err=%v body=%s", err, raw)
	}
	e.now = e.now.Add(time.Second)
	status, raw = e.request(t, http.MethodPost, "/api/v1/heartbeat", token, heartbeat("web-1", e.now, f64(40), f64(10), f64(0.1), "k2"))
	if status != http.StatusAccepted {
		t.Fatalf("heartbeat2 status=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/alerts?status=firing", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("firing alerts2 status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &alerts); err != nil || len(alerts.Alerts) != 0 {
		t.Fatalf("firing alerts after recovery: err=%v body=%s", err, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/alerts?status=resolved", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("resolved alerts status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &alerts); err != nil || len(alerts.Alerts) != 1 || alerts.Alerts[0].ResolvedAt == "" {
		t.Fatalf("resolved alert parse: err=%v body=%s", err, raw)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/alerts/"+alerts.Alerts[0].ID+"/ack", e.admin, map[string]string{"actor": "x"}); status != http.StatusConflict {
		t.Fatalf("ack resolved status=%d, want 409", status)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/nodes/web-1", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("node detail status=%d body=%s", status, raw)
	}
	var detail struct {
		Node   NodeView `json:"node"`
		Alerts []Alert  `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("node detail parse: %v", err)
	}
	if len(detail.Node.InventoryChanges) != 1 || detail.Node.InventoryChanges[0].Field != "kernel" ||
		detail.Node.InventoryChanges[0].Previous != "k1" || detail.Node.InventoryChanges[0].Current != "k2" {
		t.Fatalf("inventory changes = %+v", detail.Node.InventoryChanges)
	}
	// Unknown metrics produce an alert instead of a false healthy state.
	status, raw = e.request(t, http.MethodPost, "/api/v1/heartbeat", token, heartbeat("web-1", e.now.Add(time.Second), nil, f64(10), f64(0.1), "k2"))
	if status != http.StatusAccepted {
		t.Fatalf("heartbeat unknown status=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/alerts?status=firing", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("unknown alerts status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &alerts); err != nil || len(alerts.Alerts) != 1 || alerts.Alerts[0].Check != "memory_used_pct" || alerts.Alerts[0].Value != nil || alerts.Alerts[0].Detail == "" {
		t.Fatalf("unknown alert parse: err=%v body=%s", err, raw)
	}
}

func TestHeartbeatValidation(t *testing.T) {
	e := newTestEnv(t)
	token := createNode(t, e, "web-1")
	badSchema := heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")
	badSchema.Schema = "wrong"
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, badSchema); status != http.StatusBadRequest {
		t.Fatalf("bad schema status=%d body=%s", status, raw)
	}
	mismatch := heartbeat("web-2", e.now, f64(10), f64(10), f64(0.1), "k1")
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, mismatch); status != http.StatusBadRequest {
		t.Fatalf("node mismatch status=%d body=%s", status, raw)
	}
}

func TestMetricHistoryAndTwoNodes(t *testing.T) {
	e := newTestEnv(t)
	token1 := createNode(t, e, "web-1")
	token2 := createNode(t, e, "web-2")
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token1, heartbeat("web-1", e.now, f64(10), f64(10), f64(0.1), "k1")); status != http.StatusAccepted {
		t.Fatalf("web-1 heartbeat1 status=%d body=%s", status, raw)
	}
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token1, heartbeat("web-1", e.now.Add(time.Second), f64(20), f64(10), f64(0.1), "k1")); status != http.StatusAccepted {
		t.Fatalf("web-1 heartbeat2 status=%d body=%s", status, raw)
	}
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token2, heartbeat("web-2", e.now, f64(30), f64(10), f64(0.1), "k2")); status != http.StatusAccepted {
		t.Fatalf("web-2 heartbeat status=%d body=%s", status, raw)
	}
	status, raw := e.request(t, http.MethodGet, "/api/v1/nodes", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("list status=%d body=%s", status, raw)
	}
	var listed struct {
		Nodes []NodeView `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil || len(listed.Nodes) != 2 {
		t.Fatalf("list parse: err=%v body=%s", err, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/nodes/web-1/metrics?limit=1", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("metrics status=%d body=%s", status, raw)
	}
	var history struct {
		NodeID  string `json:"node_id"`
		Count   int    `json:"count"`
		Metrics []struct {
			Metrics metrics.Snapshot `json:"metrics"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &history); err != nil || history.NodeID != "web-1" || history.Count != 1 || len(history.Metrics) != 1 || history.Metrics[0].Metrics.MemoryUsedPct == nil || *history.Metrics[0].Metrics.MemoryUsedPct != 20 {
		t.Fatalf("metrics history parse: err=%v body=%s", err, raw)
	}
}

func TestAuditChainAndTamperDetection(t *testing.T) {
	e := newTestEnv(t)
	token := createNode(t, e, "web-1")
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, heartbeat("web-1", e.now, f64(80), f64(10), f64(0.1), "k1")); status != http.StatusAccepted {
		t.Fatalf("heartbeat status=%d body=%s", status, raw)
	}
	status, raw := e.request(t, http.MethodGet, "/api/v1/alerts?status=firing", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("alerts status=%d body=%s", status, raw)
	}
	var alerts struct {
		Alerts []Alert `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &alerts); err != nil || len(alerts.Alerts) != 1 {
		t.Fatalf("alerts parse: err=%v body=%s", err, raw)
	}
	if status, raw := e.request(t, http.MethodPost, "/api/v1/alerts/"+alerts.Alerts[0].ID+"/ack", e.admin, map[string]string{"actor": "alice"}); status != http.StatusOK {
		t.Fatalf("ack status=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/audit?limit=50", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("audit list status=%d body=%s", status, raw)
	}
	var listed struct {
		Count   int              `json:"count"`
		Entries []auditlog.Entry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil || listed.Count < 3 {
		t.Fatalf("audit list parse: err=%v body=%s", err, raw)
	}
	actions := map[string]bool{}
	for _, entry := range listed.Entries {
		actions[entry.Action] = true
	}
	for _, want := range []string{"node.create", "alert.firing", "alert.ack"} {
		if !actions[want] {
			t.Errorf("audit entries missing action %q: %+v", want, listed.Entries)
		}
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/audit/verify", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("audit verify status=%d body=%s", status, raw)
	}
	var verify struct {
		Valid   bool   `json:"valid"`
		Entries int    `json:"entries"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(raw, &verify); err != nil || !verify.Valid || verify.Entries < 3 {
		t.Fatalf("audit verify parse: err=%v body=%s", err, raw)
	}

	auditFile := filepath.Join(e.state, "audit.jsonl")
	rawFile, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(rawFile), `"action":"alert.ack"`, `"action":"alert.xck"`, 1)
	if tampered == string(rawFile) {
		t.Fatal("tamper replacement did not match")
	}
	if err := os.WriteFile(auditFile, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/audit/verify", e.admin, nil)
	if status != http.StatusOK {
		t.Fatalf("audit verify after tamper status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &verify); err != nil || verify.Valid || !strings.Contains(verify.Error, "hash mismatch") {
		t.Fatalf("tampered verify parse: err=%v body=%s", err, raw)
	}
}

func TestInvalidConfigFailsClosed(t *testing.T) {
	policyFile := writePrivate(t, "policy.json", testPolicy)
	badTokenFile := filepath.Join(t.TempDir(), "admin-bad")
	if err := os.WriteFile(badTokenFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{
		AdminTokenFile: badTokenFile,
		PolicyPath:     policyFile,
		StateDir:       filepath.Join(t.TempDir(), "state"),
	}); err == nil {
		t.Fatal("expected error for group-readable admin token")
	}
}
