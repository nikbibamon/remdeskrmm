package controlplane

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/nikbibamon/remdeskrmm/internal/auditlog"
)

const (
	mcpProtocolVersion = "2024-11-05"
	mcpServerVersion   = "0.2.0-dev"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req rpcRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "Parse error"},
		})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "Parse error"},
		})
		return
	}
	id := req.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeMCPError(w, id, -32600, "Invalid Request")
		return
	}
	if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		writeMCPResult(w, id, map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]string{"name": "remdeskrmm", "version": mcpServerVersion},
			"instructions":    "Read-only RemDesk RMM fleet observation tools. No mutation, shell or remote execution.",
		})
	case "ping":
		writeMCPResult(w, id, map[string]any{})
	case "tools/list":
		writeMCPResult(w, id, map[string]any{"tools": mcpTools()})
	case "tools/call":
		s.handleMCPToolCall(w, id, req.Params)
	default:
		writeMCPError(w, id, -32601, "Method not found")
	}
}

func (s *Server) handleMCPToolCall(w http.ResponseWriter, id json.RawMessage, rawParams json.RawMessage) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(rawParams) > 0 {
		if err := json.Unmarshal(rawParams, &params); err != nil {
			writeMCPError(w, id, -32602, "Invalid params")
			return
		}
	}
	if strings.TrimSpace(params.Name) == "" {
		writeMCPError(w, id, -32602, "Invalid params: tool name is required")
		return
	}
	result, found := s.runMCPTool(params.Name, params.Arguments)
	if !found {
		writeMCPError(w, id, -32602, "Unknown tool: "+params.Name)
		return
	}
	writeMCPResult(w, id, result)
}

func (s *Server) runMCPTool(name string, rawArgs json.RawMessage) (any, bool) {
	switch name {
	case "rmm_nodes_list":
		return s.mcpNodesList(rawArgs), true
	case "rmm_node_get":
		return s.mcpNodeGet(rawArgs), true
	case "rmm_alerts_list":
		return s.mcpAlertsList(rawArgs), true
	case "rmm_metrics_history":
		return s.mcpMetricsHistory(rawArgs), true
	case "rmm_audit_list":
		return s.mcpAuditList(rawArgs), true
	case "rmm_audit_verify":
		return s.mcpAuditVerify(), true
	default:
		return nil, false
	}
}

func mcpTools() []map[string]any {
	noArgs := map[string]any{
		"type":                 "object",
		"properties":           map[string]any{},
		"additionalProperties": false,
	}
	return []map[string]any{
		{
			"name":        "rmm_nodes_list",
			"description": "List fleet nodes with online/offline status, labels and active alert counts. Read-only.",
			"inputSchema": noArgs,
		},
		{
			"name":        "rmm_node_get",
			"description": "Get one node's latest metrics, inventory, inventory changes and alerts. Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string", "description": "Node id"},
				},
				"required":             []string{"node_id"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "rmm_alerts_list",
			"description": "List firing or resolved alerts, optionally filtered by node. Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status":  map[string]any{"type": "string", "enum": []string{"firing", "resolved"}},
					"node_id": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			"name":        "rmm_metrics_history",
			"description": "Read recent metric history for a node. Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string"},
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 20},
				},
				"required":             []string{"node_id"},
				"additionalProperties": false,
			},
		},
		{
			"name":        "rmm_audit_list",
			"description": "Read recent hash-chained audit entries. Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
				},
				"additionalProperties": false,
			},
		},
		{
			"name":        "rmm_audit_verify",
			"description": "Verify the local hash-chained audit log. Reports valid/entries/error; read-only.",
			"inputSchema": noArgs,
		},
	}
}

func (s *Server) mcpNodesList(rawArgs json.RawMessage) any {
	var args struct{}
	if err := decodeMCPArgs(rawArgs, &args); err != nil {
		return mcpToolError(err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.nodes))
	for id := range s.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]NodeSummary, 0, len(ids))
	for _, id := range ids {
		view := s.nodeViewLocked(s.nodes[id])
		patchStatus, patchUpdates := patchSummaryFields(view.LatestPatches)
		out = append(out, NodeSummary{
			ID:           view.ID,
			Name:         view.Name,
			Labels:       view.Labels,
			CreatedAt:    view.CreatedAt,
			LastSeen:     view.LastSeen,
			Status:       view.Status,
			ActiveAlerts: view.ActiveAlerts,
			PatchStatus:  patchStatus,
			PatchUpdates: patchUpdates,
		})
	}
	return mcpToolResult(map[string]any{"nodes": out})
}

func (s *Server) mcpNodeGet(rawArgs json.RawMessage) any {
	var args struct {
		NodeID string `json:"node_id"`
	}
	if err := decodeMCPArgs(rawArgs, &args); err != nil {
		return mcpToolError(err.Error())
	}
	args.NodeID = strings.TrimSpace(args.NodeID)
	if args.NodeID == "" {
		return mcpToolError("node_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	node, exists := s.nodes[args.NodeID]
	if !exists {
		return mcpToolError("node not found")
	}
	view := s.nodeViewLocked(node)
	alerts := make([]Alert, 0)
	for _, alert := range s.alerts {
		if alert.NodeID == args.NodeID {
			alerts = append(alerts, cloneAlert(alert))
		}
	}
	sortAlerts(alerts)
	return mcpToolResult(map[string]any{"node": view, "alerts": alerts})
}

func (s *Server) mcpAlertsList(rawArgs json.RawMessage) any {
	var args struct {
		Status string `json:"status"`
		NodeID string `json:"node_id"`
	}
	if err := decodeMCPArgs(rawArgs, &args); err != nil {
		return mcpToolError(err.Error())
	}
	if args.Status != "" && args.Status != "firing" && args.Status != "resolved" {
		return mcpToolError("status must be firing or resolved")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Alert, 0)
	for _, alert := range s.alerts {
		if args.Status != "" && alert.Status != args.Status {
			continue
		}
		if args.NodeID != "" && alert.NodeID != args.NodeID {
			continue
		}
		out = append(out, cloneAlert(alert))
	}
	sortAlerts(out)
	return mcpToolResult(map[string]any{"alerts": out})
}

func (s *Server) mcpMetricsHistory(rawArgs json.RawMessage) any {
	var args struct {
		NodeID string `json:"node_id"`
		Limit  int    `json:"limit"`
	}
	if err := decodeMCPArgs(rawArgs, &args); err != nil {
		return mcpToolError(err.Error())
	}
	args.NodeID = strings.TrimSpace(args.NodeID)
	if args.NodeID == "" {
		return mcpToolError("node_id is required")
	}
	limit := args.Limit
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 1000 {
		return mcpToolError("limit must be between 1 and 1000")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.nodes[args.NodeID]; !exists {
		return mcpToolError("node not found")
	}
	entries, err := s.readNodeHistory(args.NodeID, limit)
	if err != nil {
		return mcpToolError(err.Error())
	}
	return mcpToolResult(map[string]any{
		"node_id": args.NodeID,
		"count":   len(entries),
		"metrics": entries,
	})
}

func (s *Server) mcpAuditList(rawArgs json.RawMessage) any {
	var args struct {
		Limit int `json:"limit"`
	}
	if err := decodeMCPArgs(rawArgs, &args); err != nil {
		return mcpToolError(err.Error())
	}
	limit := args.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 1000 {
		return mcpToolError("limit must be between 1 and 1000")
	}
	entries, err := auditlog.Read(s.auditPath, limit)
	if err != nil {
		return mcpToolError(err.Error())
	}
	return mcpToolResult(map[string]any{
		"count":   len(entries),
		"entries": entries,
	})
}

func (s *Server) mcpAuditVerify() any {
	count, err := auditlog.Verify(s.auditPath)
	if err != nil {
		return mcpToolResult(map[string]any{
			"valid":   false,
			"entries": count,
			"error":   err.Error(),
		})
	}
	return mcpToolResult(map[string]any{
		"valid":   true,
		"entries": count,
	})
}

func decodeMCPArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		raw = json.RawMessage("{}")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("invalid arguments: " + err.Error())
	}
	return nil
}

func mcpToolResult(value any) map[string]any {
	raw, err := json.Marshal(value)
	if err != nil {
		return mcpToolError(err.Error())
	}
	return map[string]any{
		"content": []map[string]string{{"type": "text", "text": string(raw)}},
		"isError": false,
	}
}

func mcpToolError(message string) map[string]any {
	return map[string]any{
		"content": []map[string]string{{"type": "text", "text": message}},
		"isError": true,
	}
}

func sortAlerts(alerts []Alert) {
	sort.Slice(alerts, func(i, j int) bool {
		if alerts[i].StartedAt == alerts[j].StartedAt {
			return alerts[i].ID < alerts[j].ID
		}
		return alerts[i].StartedAt < alerts[j].StartedAt
	})
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}})
}
