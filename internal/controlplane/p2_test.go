package controlplane

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
	"github.com/nikbibamon/remdeskrmm/internal/protocol"
)

const testRunbookPolicy = `{
  "schema":"remdeskrmm/runbook-policy/v1",
  "runbooks":[
    {"id":"nginx-check","description":"Validate nginx config","argv":["/usr/bin/nginx","-t"],"groups":["web","prod"],"timeout_seconds":30},
    {"id":"disk-check","argv":["/usr/bin/df","-h"],"groups":["db"]}
  ]
}`

type p2Env struct {
	server   *Server
	http     *httptest.Server
	stateDir string
	admin    string
	read     string
	now      time.Time
}

func newP2Env(t *testing.T, withRunbooks bool) *p2Env {
	t.Helper()
	adminFile := writePrivate(t, "admin-token", "admin-secret\n")
	readFile := writePrivate(t, "read-token", "read-secret\n")
	policyFile := writePrivate(t, "policy.json", testPolicy)
	runbookPath := ""
	if withRunbooks {
		runbookPath = writePrivate(t, "runbooks.json", testRunbookPolicy)
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	env := &p2Env{
		stateDir: stateDir,
		admin:    "admin-secret",
		read:     "read-secret",
		now:      time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC),
	}
	srv, err := New(Config{
		AdminTokenFile:    adminFile,
		ReadTokenFile:     readFile,
		PolicyPath:        policyFile,
		StateDir:          stateDir,
		RunbookPolicyPath: runbookPath,
		OfflineAfter:      90 * time.Second,
		Now:               func() time.Time { return env.now },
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

func (e *p2Env) request(t *testing.T, method, path, token string, body any) (int, []byte) {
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

func createP2Node(t *testing.T, e *p2Env, id string) string {
	t.Helper()
	status, raw := e.request(t, http.MethodPost, "/api/v1/nodes", e.admin, map[string]any{"id": id, "name": id})
	if status != http.StatusCreated {
		t.Fatalf("create node status=%d body=%s", status, raw)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		t.Fatalf("create node token: err=%v body=%s", err, raw)
	}
	return out.Token
}

func TestHealthStatusAndRunbooksReadOnly(t *testing.T) {
	e := newP2Env(t, true)
	status, raw := e.request(t, http.MethodGet, "/healthz", "", nil)
	if status != http.StatusOK {
		t.Fatalf("healthz status=%d body=%s", status, raw)
	}
	var health map[string]any
	if err := json.Unmarshal(raw, &health); err != nil || health["status"] != "ok" || health["stop_active"] != false {
		t.Fatalf("healthz=%s err=%v", raw, err)
	}
	if status, _ := e.request(t, http.MethodGet, "/api/v1/status", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("status without token=%d, want 401", status)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/status", e.read, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s", status, raw)
	}
	var st statusOutput
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("status decode: %v body=%s", err, raw)
	}
	if st.Schema != statusSchema || st.Status != "ok" || st.StopActive || st.NodesTotal != 0 ||
		st.RunbookPolicies != 2 || !st.AuditValid || st.AuditEntries != 0 {
		t.Fatalf("unexpected status: %+v", st)
	}

	stopPath := filepath.Join(e.stateDir, "STOP")
	if err := os.WriteFile(stopPath, []byte("stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, raw = e.request(t, http.MethodGet, "/healthz", "", nil)
	var stoppedHealth map[string]any
	if status != http.StatusOK || json.Unmarshal(raw, &stoppedHealth) != nil || stoppedHealth["stop_active"] != true {
		t.Fatalf("healthz with STOP=%d %s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/status", e.read, nil)
	if err := json.Unmarshal(raw, &st); err != nil || status != http.StatusOK {
		t.Fatalf("status with STOP decode: %v %s", err, raw)
	}
	if st.Status != "stopped" || !st.StopActive {
		t.Fatalf("status with STOP: %+v", st)
	}
	_ = os.Remove(stopPath)

	if status, _ := e.request(t, http.MethodGet, "/api/v1/runbooks", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("runbooks without token=%d, want 401", status)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/runbooks", e.read, nil)
	if status != http.StatusOK {
		t.Fatalf("runbooks=%d body=%s", status, raw)
	}
	var books runbooksOutput
	if err := json.Unmarshal(raw, &books); err != nil {
		t.Fatalf("runbooks decode: %v body=%s", err, raw)
	}
	if books.Schema != runbooksSchema || books.StopActive || len(books.Runbooks) != 2 {
		t.Fatalf("runbooks=%+v", books)
	}
	if books.Runbooks[0].ID != "nginx-check" || books.Runbooks[0].TimeoutSeconds != 30 ||
		books.Runbooks[1].ID != "disk-check" || books.Runbooks[1].TimeoutSeconds != 30 {
		t.Fatalf("runbook views=%+v", books.Runbooks)
	}
	if status, _ := e.request(t, http.MethodPost, "/api/v1/nodes", e.read, map[string]any{"id": "nope"}); status != http.StatusUnauthorized {
		t.Fatalf("read token mutation status=%d, want 401", status)
	}

	emptyEnv := newP2Env(t, false)
	status, raw = emptyEnv.request(t, http.MethodGet, "/api/v1/runbooks", emptyEnv.read, nil)
	if status != http.StatusOK || json.Unmarshal(raw, &books) != nil || books.Runbooks == nil || len(books.Runbooks) != 0 {
		t.Fatalf("empty runbooks status=%d body=%s", status, raw)
	}
}

func testHeartbeat(nodeID string, patches *patchinv.Summary) protocol.Heartbeat {
	return protocol.Heartbeat{
		Schema: protocol.HeartbeatSchema,
		NodeID: nodeID,
		SentAt: "2026-12-31T11:00:00Z",
		Inventory: inventory.Inventory{
			Hostname: nodeID,
			CPUCount: 2,
		},
		Metrics: metrics.Snapshot{
			CollectedAt:   "2026-12-31T11:00:00Z",
			MemoryUsedPct: f64(20),
			DiskUsedPct:   f64(10),
			DiskPath:      "/",
		},
		Patches: patches,
	}
}

func TestHeartbeatPatchesVisibility(t *testing.T) {
	e := newP2Env(t, true)
	token := createP2Node(t, e, "web-1")
	known := &patchinv.Summary{
		Schema:            patchinv.Schema,
		CollectedAt:       "2026-12-31T11:00:00Z",
		Status:            patchinv.StatusOK,
		Manager:           patchinv.ManagerAPT,
		InstalledPackages: 4,
		UpdateCount:       1,
		UpdatesAvailable: []patchinv.Update{
			{Package: "nginx", Architecture: "amd64", InstalledVersion: "1.18.0-6", AvailableVersion: "1.18.0-7"},
		},
	}
	status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, testHeartbeat("web-1", known))
	if status != http.StatusAccepted {
		t.Fatalf("heartbeat=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/nodes/web-1", e.read, nil)
	if status != http.StatusOK {
		t.Fatalf("node get=%d body=%s", status, raw)
	}
	var detail struct {
		Node NodeView `json:"node"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("node decode: %v body=%s", err, raw)
	}
	if detail.Node.LatestPatches == nil || detail.Node.LatestPatches.Status != patchinv.StatusOK || detail.Node.LatestPatches.UpdateCount != 1 {
		t.Fatalf("latest_patches=%+v", detail.Node.LatestPatches)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/status", e.read, nil)
	var st statusOutput
	if err := json.Unmarshal(raw, &st); status != http.StatusOK || err != nil {
		t.Fatalf("status=%d err=%v body=%s", status, err, raw)
	}
	if st.NodesTotal != 1 || st.NodesOnline != 1 || st.PatchKnownNodes != 1 || st.PatchUnknownNodes != 0 || st.PatchUpdatesTotal != 1 {
		t.Fatalf("status patches: %+v", st)
	}

	unknown := &patchinv.Summary{
		Schema:            patchinv.Schema,
		CollectedAt:       "2026-12-31T11:01:00Z",
		Status:            patchinv.StatusUnknown,
		Manager:           patchinv.ManagerUnknown,
		InstalledPackages: 0,
		UpdateCount:       0,
		UpdatesAvailable:  []patchinv.Update{},
		Errors:            []string{"dpkg status unavailable"},
	}
	status, raw = e.request(t, http.MethodPost, "/api/v1/heartbeat", token, testHeartbeat("web-1", unknown))
	if status != http.StatusAccepted {
		t.Fatalf("unknown patches heartbeat=%d body=%s", status, raw)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/status", e.read, nil)
	if err := json.Unmarshal(raw, &st); status != http.StatusOK || err != nil {
		t.Fatalf("status unknown decode: %v", err)
	}
	if st.PatchKnownNodes != 0 || st.PatchUnknownNodes != 1 || st.PatchUpdatesTotal != 0 {
		t.Fatalf("status after unknown patches: %+v", st)
	}

	badSchema := *known
	badSchema.Schema = "wrong"
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, testHeartbeat("web-1", &badSchema)); status != http.StatusBadRequest {
		t.Fatalf("bad patches schema status=%d body=%s, want 400", status, raw)
	}
	badCounts := *known
	badCounts.UpdateCount = 2
	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", token, testHeartbeat("web-1", &badCounts)); status != http.StatusBadRequest {
		t.Fatalf("inconsistent patches status=%d body=%s, want 400", status, raw)
	}
}

func TestStatusReportsAuditTamper(t *testing.T) {
	e := newP2Env(t, false)
	_ = createP2Node(t, e, "web-1")
	status, raw := e.request(t, http.MethodGet, "/api/v1/status", e.read, nil)
	var st statusOutput
	if err := json.Unmarshal(raw, &st); status != http.StatusOK || err != nil {
		t.Fatalf("status=%d err=%v", status, err)
	}
	if !st.AuditValid || st.AuditEntries != 1 {
		t.Fatalf("audit before tamper: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(e.stateDir, "audit.jsonl"), []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, raw = e.request(t, http.MethodGet, "/api/v1/status", e.read, nil)
	if err := json.Unmarshal(raw, &st); status != http.StatusOK || err != nil {
		t.Fatalf("status tampered=%d err=%v body=%s", status, err, raw)
	}
	if st.AuditValid {
		t.Fatalf("audit_valid=true after tamper: %+v", st)
	}
}

func TestNewRejectsBadRunbookPolicy(t *testing.T) {
	base := newP2Env(t, false)
	_ = base
	t.Run("invalid runbook policy", func(t *testing.T) {
		adminFile := writePrivate(t, "admin-token", "admin-secret\n")
		policyFile := writePrivate(t, "policy.json", testPolicy)
		badRunbook := writePrivate(t, "runbooks.json", `{"schema":"wrong","runbooks":[]}`)
		_, err := New(Config{
			AdminTokenFile:    adminFile,
			PolicyPath:        policyFile,
			StateDir:          filepath.Join(t.TempDir(), "state"),
			RunbookPolicyPath: badRunbook,
		})
		if err == nil {
			t.Fatal("New accepted invalid runbook policy")
		}
	})
}
