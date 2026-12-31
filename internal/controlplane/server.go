// Package controlplane implements the RemDesk RMM fleet control plane: node
// enrollment and token rotation/revocation, heartbeat ingestion, metric
// history, threshold alerts and inventory diffs.
package controlplane

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/auditlog"
	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
	"github.com/nikbibamon/remdeskrmm/internal/policy"
	"github.com/nikbibamon/remdeskrmm/internal/protocol"
	"github.com/nikbibamon/remdeskrmm/internal/runbook"
	"github.com/nikbibamon/remdeskrmm/internal/secretfile"
	"github.com/nikbibamon/remdeskrmm/internal/stop"
)

const (
	defaultOfflineAfter = 90 * time.Second
	maxBodyBytes        = 1 << 20
)

var nodeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Config configures a control-plane server.
type Config struct {
	AdminTokenFile    string
	ReadTokenFile     string
	PolicyPath        string
	StateDir          string
	AuditFile         string
	RunbookPolicyPath string
	StopFile          string
	OfflineAfter      time.Duration
	Now               func() time.Time
}

// Server holds the in-memory fleet state and persists it as JSON on disk.
type Server struct {
	adminToken   string
	readToken    string
	policyCfg    *policy.Config
	runbookCfg   *runbook.Policy
	stateDir     string
	stopFile     string
	auditPath    string
	offlineAfter time.Duration
	now          func() time.Time

	mu         sync.Mutex
	nodes      map[string]*Node
	alerts     map[string]*Alert
	active     map[string]string
	tokenIndex map[string]string
	history    *os.File
	audit      *auditlog.Logger
	handler    http.Handler
}

// New validates configuration, loads persisted state and opens the metric
// history file. It fails closed on missing/invalid admin token or policy.
func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.StateDir) == "" {
		return nil, errors.New("state dir is required")
	}
	adminToken, err := secretfile.Read(cfg.AdminTokenFile)
	if err != nil {
		return nil, err
	}
	readToken := ""
	if strings.TrimSpace(cfg.ReadTokenFile) != "" {
		readToken, err = secretfile.Read(cfg.ReadTokenFile)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(readToken), []byte(adminToken)) == 1 {
			return nil, errors.New("read token must differ from admin token")
		}
	}
	policyCfg, err := policy.Load(cfg.PolicyPath)
	if err != nil {
		return nil, err
	}
	var runbookCfg *runbook.Policy
	if strings.TrimSpace(cfg.RunbookPolicyPath) != "" {
		runbookCfg, err = runbook.LoadPolicy(cfg.RunbookPolicyPath)
		if err != nil {
			return nil, err
		}
	}
	offlineAfter := cfg.OfflineAfter
	if offlineAfter <= 0 {
		offlineAfter = defaultOfflineAfter
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	stopFile := strings.TrimSpace(cfg.StopFile)
	if stopFile == "" {
		stopFile = filepath.Join(cfg.StateDir, "STOP")
	}
	s := &Server{
		adminToken:   adminToken,
		readToken:    readToken,
		policyCfg:    policyCfg,
		runbookCfg:   runbookCfg,
		stateDir:     cfg.StateDir,
		stopFile:     stopFile,
		offlineAfter: offlineAfter,
		now:          now,
		nodes:        map[string]*Node{},
		alerts:       map[string]*Alert{},
		active:       map[string]string{},
		tokenIndex:   map[string]string{},
	}
	if err := s.loadStateLocked(); err != nil {
		return nil, err
	}
	history, err := os.OpenFile(s.historyPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open metrics history: %w", err)
	}
	s.history = history
	auditPath := strings.TrimSpace(cfg.AuditFile)
	if auditPath == "" {
		auditPath = filepath.Join(cfg.StateDir, "audit.jsonl")
	}
	auditLog, err := auditlog.Open(auditPath)
	if err != nil {
		_ = history.Close()
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	s.auditPath = auditPath
	s.audit = auditLog
	s.handler = s.routes()
	return s, nil
}

// Close closes the metrics history and audit files.
func (s *Server) Close() error {
	var errs []error
	if s.history != nil {
		if err := s.history.Close(); err != nil {
			errs = append(errs, err)
		}
		s.history = nil
	}
	if s.audit != nil {
		if err := s.audit.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Handler returns the HTTP handler for the control plane API.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /api/v1/nodes", s.requireAdmin(s.handleCreateNode))
	mux.HandleFunc("GET /api/v1/nodes", s.requireRead(s.handleListNodes))
	mux.HandleFunc("GET /api/v1/nodes/{id}", s.requireRead(s.handleGetNode))
	mux.HandleFunc("GET /api/v1/nodes/{id}/metrics", s.requireRead(s.handleNodeMetrics))
	mux.HandleFunc("POST /api/v1/nodes/{id}/rotate-token", s.requireAdmin(s.handleRotateToken))
	mux.HandleFunc("DELETE /api/v1/nodes/{id}/token", s.requireAdmin(s.handleRevokeToken))
	mux.HandleFunc("POST /api/v1/heartbeat", s.requireNode(s.handleHeartbeat))
	mux.HandleFunc("GET /api/v1/alerts", s.requireRead(s.handleListAlerts))
	mux.HandleFunc("POST /api/v1/alerts/{id}/ack", s.requireAdmin(s.handleAckAlert))
	mux.HandleFunc("GET /api/v1/audit", s.requireRead(s.handleListAudit))
	mux.HandleFunc("GET /api/v1/audit/verify", s.requireRead(s.handleVerifyAudit))
	mux.HandleFunc("GET /api/v1/status", s.requireRead(s.handleStatus))
	mux.HandleFunc("GET /api/v1/runbooks", s.requireRead(s.handleListRunbooks))
	mux.HandleFunc("POST /mcp", s.requireRead(s.handleMCP))
	return mux
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "admin bearer token required")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "admin or read bearer token required")
			return
		}
		adminOK := subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) == 1
		readOK := s.readToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.readToken)) == 1
		if !adminOK && !readOK {
			writeError(w, http.StatusUnauthorized, "unauthorized", "admin or read bearer token required")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireNode(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "node bearer token required")
			return
		}
		hash := hashToken(token)
		s.mu.Lock()
		nodeID, exists := s.tokenIndex[hash]
		s.mu.Unlock()
		if !exists {
			writeError(w, http.StatusUnauthorized, "unauthorized", "unknown or revoked node token")
			return
		}
		next(w, r, nodeID)
	}
}

func bearerToken(r *http.Request) (string, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"stop_active": stop.Active(s.stopFile),
	})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string            `json:"id"`
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	id := strings.TrimSpace(req.ID)
	if !nodeIDPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "bad_node_id", "node id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
		return
	}
	token, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = id
	}
	at := s.nowTimeString()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.nodes[id]; exists {
		writeError(w, http.StatusConflict, "node_exists", "node already exists")
		return
	}
	node := &Node{
		ID:        id,
		Name:      name,
		Labels:    req.Labels,
		TokenHash: hashToken(token),
		CreatedAt: at,
	}
	s.nodes[id] = node
	s.tokenIndex[node.TokenHash] = id
	if err := s.saveStateLocked(); err != nil {
		delete(s.nodes, id)
		delete(s.tokenIndex, node.TokenHash)
		writeError(w, http.StatusInternalServerError, "state_error", err.Error())
		return
	}
	if err := s.audit.Append(at, "admin", "node.create", id, name); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         id,
		"name":       name,
		"token":      token,
		"created_at": at,
	})
}

func (s *Server) handleListNodes(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.nodes))
	for id := range s.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	views := make([]NodeView, 0, len(ids))
	for _, id := range ids {
		views = append(views, s.nodeViewLocked(s.nodes[id]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": views})
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	node, exists := s.nodes[id]
	if !exists {
		writeError(w, http.StatusNotFound, "node_not_found", "node not found")
		return
	}
	view := s.nodeViewLocked(node)
	alerts := make([]Alert, 0)
	for _, alert := range s.alerts {
		if alert.NodeID == id {
			alerts = append(alerts, cloneAlert(alert))
		}
	}
	sort.Slice(alerts, func(i, j int) bool {
		if alerts[i].StartedAt == alerts[j].StartedAt {
			return alerts[i].ID < alerts[j].ID
		}
		return alerts[i].StartedAt < alerts[j].StartedAt
	})
	writeJSON(w, http.StatusOK, map[string]any{"node": view, "alerts": alerts})
}

func (s *Server) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad_limit", "limit must be a positive integer")
			return
		}
		if n > 1000 {
			n = 1000
		}
		limit = n
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.nodes[id]; !exists {
		writeError(w, http.StatusNotFound, "node_not_found", "node not found")
		return
	}
	entries, err := s.readNodeHistory(id, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "history_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": id,
		"count":   len(entries),
		"metrics": entries,
	})
}

func (s *Server) handleRotateToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	token, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	node, exists := s.nodes[id]
	if !exists {
		writeError(w, http.StatusNotFound, "node_not_found", "node not found")
		return
	}
	oldHash := node.TokenHash
	oldRevoked := node.TokenRevoked
	newHash := hashToken(token)
	delete(s.tokenIndex, oldHash)
	node.TokenHash = newHash
	node.TokenRevoked = false
	s.tokenIndex[newHash] = id
	if err := s.saveStateLocked(); err != nil {
		delete(s.tokenIndex, newHash)
		node.TokenHash = oldHash
		node.TokenRevoked = oldRevoked
		if oldHash != "" && !oldRevoked {
			s.tokenIndex[oldHash] = id
		}
		writeError(w, http.StatusInternalServerError, "state_error", err.Error())
		return
	}
	if err := s.audit.Append(s.nowTimeString(), "admin", "node.rotate_token", id, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "token": token})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	node, exists := s.nodes[id]
	if !exists {
		writeError(w, http.StatusNotFound, "node_not_found", "node not found")
		return
	}
	oldRevoked := node.TokenRevoked
	node.TokenRevoked = true
	delete(s.tokenIndex, node.TokenHash)
	if err := s.saveStateLocked(); err != nil {
		node.TokenRevoked = oldRevoked
		if node.TokenHash != "" && !oldRevoked {
			s.tokenIndex[node.TokenHash] = id
		}
		writeError(w, http.StatusInternalServerError, "state_error", err.Error())
		return
	}
	if err := s.audit.Append(s.nowTimeString(), "admin", "node.revoke_token", id, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": true})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, authenticatedNodeID string) {
	var hb protocol.Heartbeat
	if err := decodeJSONBody(w, r, &hb); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if hb.Schema != protocol.HeartbeatSchema {
		writeError(w, http.StatusBadRequest, "bad_schema", fmt.Sprintf("heartbeat schema %q, want %q", hb.Schema, protocol.HeartbeatSchema))
		return
	}
	if hb.NodeID == "" || hb.NodeID != authenticatedNodeID {
		writeError(w, http.StatusBadRequest, "node_mismatch", "heartbeat node_id does not match authenticated node")
		return
	}
	if hb.Patches != nil {
		if hb.Patches.Schema != patchinv.Schema {
			writeError(w, http.StatusBadRequest, "bad_schema", fmt.Sprintf("patches schema %q, want %q", hb.Patches.Schema, patchinv.Schema))
			return
		}
		if hb.Patches.Status != patchinv.StatusOK && hb.Patches.Status != patchinv.StatusUnknown {
			writeError(w, http.StatusBadRequest, "bad_request", "patches status must be ok or unknown")
			return
		}
		if hb.Patches.UpdateCount < 0 || hb.Patches.InstalledPackages < 0 || hb.Patches.UpdateCount != len(hb.Patches.UpdatesAvailable) {
			writeError(w, http.StatusBadRequest, "bad_request", "patches counts are inconsistent")
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	node, exists := s.nodes[authenticatedNodeID]
	if !exists {
		writeError(w, http.StatusUnauthorized, "unauthorized", "node not found")
		return
	}
	now := s.now().UTC()
	at := now.Format(time.RFC3339Nano)
	var previousInventory inventory.Inventory
	if node.LatestInventory != nil {
		previousInventory = *node.LatestInventory
	}
	inv := hb.Inventory
	snap := hb.Metrics
	node.LastSeen = at
	node.LatestInventory = &inv
	node.LatestMetrics = &snap
	if hb.Patches != nil {
		node.LatestPatches = hb.Patches
	}
	node.InventoryChanges = inventoryChanges(previousInventory, inv)
	result := policy.Evaluate(s.policyCfg, snap, inv.CPUCount)
	events := s.applyChecksLocked(node.ID, result.Checks, at)
	for _, event := range events {
		if err := s.audit.Append(at, "agent", event.action, event.nodeID, event.detail); err != nil {
			writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
			return
		}
	}
	if err := s.appendHistoryLocked(node.ID, at, snap); err != nil {
		writeError(w, http.StatusInternalServerError, "history_error", err.Error())
		return
	}
	if err := s.saveStateLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "state_error", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, protocol.HeartbeatAck{
		Schema:     protocol.AckSchema,
		Accepted:   true,
		ServerTime: at,
	})
}

type alertAuditEvent struct {
	action string
	nodeID string
	detail string
}

func (s *Server) applyChecksLocked(nodeID string, checks []policy.Check, at string) []alertAuditEvent {
	events := make([]alertAuditEvent, 0)
	seen := make(map[string]struct{}, len(checks))
	for _, check := range checks {
		seen[check.Name] = struct{}{}
		key := alertKey(nodeID, check.Name)
		activeID, active := s.active[key]
		if check.Status == policy.StatusOK {
			if active {
				if alert, ok := s.alerts[activeID]; ok {
					alert.Status = "resolved"
					alert.ResolvedAt = at
					alert.Value = cloneFloat(check.Value)
					events = append(events, alertAuditEvent{
						action: "alert.resolved",
						nodeID: nodeID,
						detail: alert.ID + " (" + check.Name + ")",
					})
				}
				delete(s.active, key)
			}
			continue
		}
		if active {
			if alert, ok := s.alerts[activeID]; ok {
				alert.Value = cloneFloat(check.Value)
				alert.Threshold = check.Threshold
				alert.Detail = check.Detail
			}
			continue
		}
		id := newAlertID()
		s.alerts[id] = &Alert{
			ID:        id,
			NodeID:    nodeID,
			Check:     check.Name,
			Status:    "firing",
			Value:     cloneFloat(check.Value),
			Threshold: check.Threshold,
			Detail:    check.Detail,
			StartedAt: at,
		}
		s.active[key] = id
		events = append(events, alertAuditEvent{
			action: "alert.firing",
			nodeID: nodeID,
			detail: id + " (" + check.Name + ")",
		})
	}
	prefix := nodeID + "|"
	for key, id := range s.active {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		checkName := strings.TrimPrefix(key, prefix)
		if _, stillPresent := seen[checkName]; stillPresent {
			continue
		}
		if alert, ok := s.alerts[id]; ok {
			alert.Status = "resolved"
			alert.ResolvedAt = at
			events = append(events, alertAuditEvent{
				action: "alert.resolved",
				nodeID: nodeID,
				detail: alert.ID + " (" + checkName + ")",
			})
		}
		delete(s.active, key)
	}
	return events
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	statusFilter := r.URL.Query().Get("status")
	if statusFilter != "" && statusFilter != "firing" && statusFilter != "resolved" {
		writeError(w, http.StatusBadRequest, "bad_status", "status must be firing or resolved")
		return
	}
	nodeFilter := r.URL.Query().Get("node_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Alert, 0)
	for _, alert := range s.alerts {
		if statusFilter != "" && alert.Status != statusFilter {
			continue
		}
		if nodeFilter != "" && alert.NodeID != nodeFilter {
			continue
		}
		out = append(out, cloneAlert(alert))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt == out[j].StartedAt {
			return out[i].ID < out[j].ID
		}
		return out[i].StartedAt < out[j].StartedAt
	})
	writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Actor string `json:"actor"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
	if err := decoder.Decode(&req); err != nil && err != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "operator"
	}
	if len(actor) > 100 {
		writeError(w, http.StatusBadRequest, "bad_actor", "actor is too long")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	alert, exists := s.alerts[id]
	if !exists {
		writeError(w, http.StatusNotFound, "alert_not_found", "alert not found")
		return
	}
	if alert.Status == "resolved" {
		writeError(w, http.StatusConflict, "alert_resolved", "resolved alert cannot be acknowledged")
		return
	}
	if alert.AckedAt == "" {
		alert.AckedAt = s.nowTimeString()
		alert.AckedBy = actor
		if err := s.saveStateLocked(); err != nil {
			alert.AckedAt = ""
			alert.AckedBy = ""
			writeError(w, http.StatusInternalServerError, "state_error", err.Error())
			return
		}
		if err := s.audit.Append(alert.AckedAt, actor, "alert.ack", alert.NodeID, alert.ID+" ("+alert.Check+")"); err != nil {
			writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, cloneAlert(alert))
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad_limit", "limit must be a positive integer")
			return
		}
		if n > 1000 {
			n = 1000
		}
		limit = n
	}
	entries, err := auditlog.Read(s.auditPath, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(entries),
		"entries": entries,
	})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, _ *http.Request) {
	count, err := auditlog.Verify(s.auditPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":   false,
			"entries": count,
			"error":   err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":   true,
		"entries": count,
	})
}

func (s *Server) nodeViewLocked(node *Node) NodeView {
	status := "offline"
	if node.LastSeen != "" {
		if lastSeen, err := time.Parse(time.RFC3339Nano, node.LastSeen); err == nil {
			if s.now().UTC().Sub(lastSeen) <= s.offlineAfter {
				status = "online"
			}
		}
	}
	activeAlerts := 0
	prefix := node.ID + "|"
	for key := range s.active {
		if strings.HasPrefix(key, prefix) {
			activeAlerts++
		}
	}
	view := NodeView{
		ID:               node.ID,
		Name:             node.Name,
		Labels:           node.Labels,
		CreatedAt:        node.CreatedAt,
		LastSeen:         node.LastSeen,
		Status:           status,
		LatestMetrics:    node.LatestMetrics,
		LatestInventory:  node.LatestInventory,
		LatestPatches:    node.LatestPatches,
		InventoryChanges: node.InventoryChanges,
		ActiveAlerts:     activeAlerts,
	}
	return view
}

func (s *Server) nowTimeString() string {
	return s.now().UTC().Format(time.RFC3339Nano)
}
