package controlplane

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func newTestEnvWithReadToken(t *testing.T, readToken string) *testEnv {
	t.Helper()
	adminFile := writePrivate(t, "admin-token", "admin-secret\n")
	readFile := writePrivate(t, "read-token", readToken)
	policyFile := writePrivate(t, "policy.json", testPolicy)
	stateDir := filepath.Join(t.TempDir(), "state")
	env := &testEnv{
		now:   time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		state: stateDir,
		admin: "admin-secret",
	}
	srv, err := New(Config{
		AdminTokenFile: adminFile,
		ReadTokenFile:  readFile,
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

func mcpCall(t *testing.T, e *testEnv, token, method string, params any, id any) (int, []byte) {
	t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		body["id"] = id
	}
	if params != nil {
		body["params"] = params
	}
	return e.request(t, http.MethodPost, "/mcp", token, body)
}

type testMCPResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type testMCPToolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func mcpToolResultJSON(t *testing.T, raw []byte) (testMCPToolResult, []byte) {
	t.Helper()
	var resp testMCPResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("MCP response parse: %v body=%s", err, raw)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected MCP error: %+v body=%s", resp.Error, raw)
	}
	var result testMCPToolResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("MCP result parse: %v body=%s", err, raw)
	}
	if len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("unexpected MCP content: %+v", result)
	}
	return result, []byte(result.Content[0].Text)
}

func TestReadTokenPermissionsAndMCP(t *testing.T) {
	e := newTestEnvWithReadToken(t, "read-secret\n")
	nodeToken := createNode(t, e, "web-1")
	read := "read-secret"

	if status, raw := e.request(t, http.MethodGet, "/api/v1/nodes", read, nil); status != http.StatusOK {
		t.Fatalf("read list status=%d body=%s", status, raw)
	}
	if status, raw := e.request(t, http.MethodPost, "/api/v1/nodes", read, map[string]any{"id": "forbidden"}); status != http.StatusUnauthorized {
		t.Fatalf("read create status=%d body=%s, want 401", status, raw)
	}
	if status, raw := e.request(t, http.MethodPost, "/api/v1/alerts/any/ack", read, map[string]string{"actor": "reader"}); status != http.StatusUnauthorized {
		t.Fatalf("read ack status=%d body=%s, want 401", status, raw)
	}
	if status, raw := e.request(t, http.MethodGet, "/api/v1/nodes", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("anonymous list status=%d body=%s, want 401", status, raw)
	}
	if status, raw := mcpCall(t, e, "", "initialize", map[string]any{}, 1); status != http.StatusUnauthorized {
		t.Fatalf("anonymous MCP status=%d body=%s, want 401", status, raw)
	}

	status, raw := mcpCall(t, e, read, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "test", "version": "1"},
	}, 1)
	if status != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", status, raw)
	}
	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
			Capabilities map[string]any `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &initResp); err != nil || initResp.Result.ProtocolVersion != "2024-11-05" ||
		initResp.Result.ServerInfo.Name != "remdeskrmm" || initResp.Result.Capabilities["tools"] == nil {
		t.Fatalf("initialize parse: err=%v body=%s", err, raw)
	}

	status, raw = mcpCall(t, e, read, "notifications/initialized", nil, nil)
	if status != http.StatusAccepted {
		t.Fatalf("notification status=%d body=%s, want 202", status, raw)
	}

	status, raw = mcpCall(t, e, read, "tools/list", nil, 2)
	if status != http.StatusOK {
		t.Fatalf("tools/list status=%d body=%s", status, raw)
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &listResp); err != nil || len(listResp.Result.Tools) != 6 {
		t.Fatalf("tools/list parse: err=%v body=%s", err, raw)
	}
	wantTools := map[string]bool{
		"rmm_nodes_list": false, "rmm_node_get": false, "rmm_alerts_list": false,
		"rmm_metrics_history": false, "rmm_audit_list": false, "rmm_audit_verify": false,
	}
	for _, tool := range listResp.Result.Tools {
		if tool.Description == "" || tool.InputSchema["type"] != "object" {
			t.Errorf("tool %q missing description/schema", tool.Name)
		}
		if _, ok := wantTools[tool.Name]; ok {
			wantTools[tool.Name] = true
		}
	}
	for name, present := range wantTools {
		if !present {
			t.Errorf("tools/list missing %q", name)
		}
	}

	if status, raw := mcpCall(t, e, read, "tools/call", map[string]any{
		"name":      "rmm_nodes_list",
		"arguments": map[string]any{},
	}, 3); status != http.StatusOK {
		t.Fatalf("nodes list status=%d body=%s", status, raw)
	} else {
		toolResult, data := mcpToolResultJSON(t, raw)
		if toolResult.IsError {
			t.Fatalf("nodes list returned tool error: %s", data)
		}
		var nodes struct {
			Nodes []NodeSummary `json:"nodes"`
		}
		if err := json.Unmarshal(data, &nodes); err != nil || len(nodes.Nodes) != 1 || nodes.Nodes[0].ID != "web-1" {
			t.Fatalf("nodes list data: err=%v data=%s", err, data)
		}
	}

	if status, raw := mcpCall(t, e, read, "tools/call", map[string]any{
		"name":      "rmm_node_get",
		"arguments": map[string]any{"node_id": "missing"},
	}, 4); status != http.StatusOK {
		t.Fatalf("node get missing status=%d body=%s", status, raw)
	} else if result, _ := mcpToolResultJSON(t, raw); !result.IsError {
		t.Fatalf("missing node should be tool error: %s", raw)
	}

	if status, raw := e.request(t, http.MethodPost, "/api/v1/heartbeat", nodeToken,
		heartbeat("web-1", e.now, f64(80), f64(10), f64(0.1), "k1")); status != http.StatusAccepted {
		t.Fatalf("heartbeat status=%d body=%s", status, raw)
	}

	if status, raw := mcpCall(t, e, read, "tools/call", map[string]any{
		"name":      "rmm_alerts_list",
		"arguments": map[string]any{"status": "firing", "node_id": "web-1"},
	}, 5); status != http.StatusOK {
		t.Fatalf("alerts list status=%d body=%s", status, raw)
	} else {
		_, data := mcpToolResultJSON(t, raw)
		var alerts struct {
			Alerts []Alert `json:"alerts"`
		}
		if err := json.Unmarshal(data, &alerts); err != nil || len(alerts.Alerts) != 1 || alerts.Alerts[0].Check != "memory_used_pct" {
			t.Fatalf("alerts list data: err=%v data=%s", err, data)
		}
	}

	if status, raw := mcpCall(t, e, read, "tools/call", map[string]any{
		"name":      "rmm_metrics_history",
		"arguments": map[string]any{"node_id": "web-1", "limit": 1},
	}, 6); status != http.StatusOK {
		t.Fatalf("metrics history status=%d body=%s", status, raw)
	} else {
		_, data := mcpToolResultJSON(t, raw)
		var history struct {
			NodeID  string         `json:"node_id"`
			Count   int            `json:"count"`
			Metrics []HistoryEntry `json:"metrics"`
		}
		if err := json.Unmarshal(data, &history); err != nil || history.NodeID != "web-1" || history.Count != 1 {
			t.Fatalf("metrics history data: err=%v data=%s", err, data)
		}
	}

	status, raw = mcpCall(t, e, read, "tools/call", map[string]any{
		"name":      "rmm_audit_verify",
		"arguments": map[string]any{},
	}, 7)
	if status != http.StatusOK {
		t.Fatalf("audit verify status=%d body=%s", status, raw)
	} else {
		_, data := mcpToolResultJSON(t, raw)
		var verify struct {
			Valid   bool `json:"valid"`
			Entries int  `json:"entries"`
		}
		if err := json.Unmarshal(data, &verify); err != nil || !verify.Valid || verify.Entries < 2 {
			t.Fatalf("audit verify data: err=%v data=%s", err, data)
		}
	}

	status, raw = mcpCall(t, e, read, "tools/call", map[string]any{
		"name":      "unknown_tool",
		"arguments": map[string]any{},
	}, 8)
	if status != http.StatusOK {
		t.Fatalf("unknown tool status=%d body=%s", status, raw)
	}
	var errResp testMCPResponse
	if err := json.Unmarshal(raw, &errResp); err != nil || errResp.Error == nil || errResp.Error.Code != -32602 {
		t.Fatalf("unknown tool error: err=%v body=%s", err, raw)
	}

	status, raw = mcpCall(t, e, read, "no_such_method", nil, 9)
	if status != http.StatusOK {
		t.Fatalf("unknown method status=%d body=%s", status, raw)
	}
	errResp = testMCPResponse{}
	if err := json.Unmarshal(raw, &errResp); err != nil || errResp.Error == nil || errResp.Error.Code != -32601 {
		t.Fatalf("unknown method error: err=%v body=%s", err, raw)
	}
}

func TestReadTokenMustDifferFromAdmin(t *testing.T) {
	adminFile := writePrivate(t, "admin-token", "same-secret\n")
	policyFile := writePrivate(t, "policy.json", testPolicy)
	if _, err := New(Config{
		AdminTokenFile: adminFile,
		ReadTokenFile:  adminFile,
		PolicyPath:     policyFile,
		StateDir:       filepath.Join(t.TempDir(), "state"),
	}); err == nil {
		t.Fatal("New accepted identical admin and read tokens")
	}
}
