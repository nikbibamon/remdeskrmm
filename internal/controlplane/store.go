package controlplane

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
)

func newToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate node token: %w", err)
	}
	return "rmm_" + base64.RawURLEncoding.EncodeToString(raw), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newAlertID() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("al_%d", time.Now().UnixNano())
	}
	return "al_" + hex.EncodeToString(raw)
}

func cloneFloat(v *float64) *float64 {
	if v == nil {
		return nil
	}
	copied := *v
	return &copied
}

func cloneAlert(a *Alert) Alert {
	if a == nil {
		return Alert{}
	}
	out := *a
	out.Value = cloneFloat(a.Value)
	return out
}

func (s *Server) statePath() string {
	return filepath.Join(s.stateDir, "state.json")
}

func (s *Server) historyPath() string {
	return filepath.Join(s.stateDir, "metrics.jsonl")
}

func (s *Server) loadStateLocked() error {
	raw, err := os.ReadFile(s.statePath())
	if err != nil {
		if os.IsNotExist(err) {
			s.nodes = map[string]*Node{}
			s.alerts = map[string]*Alert{}
			s.active = map[string]string{}
			return nil
		}
		return fmt.Errorf("read state: %w", err)
	}
	var state stateFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return fmt.Errorf("parse state: %w", err)
	}
	if state.Nodes == nil {
		state.Nodes = map[string]*Node{}
	}
	if state.Alerts == nil {
		state.Alerts = map[string]*Alert{}
	}
	if state.Active == nil {
		state.Active = map[string]string{}
	}
	s.nodes = state.Nodes
	s.alerts = state.Alerts
	s.active = state.Active
	s.buildTokenIndexLocked()
	return nil
}

func (s *Server) saveStateLocked() error {
	state := stateFile{Nodes: s.nodes, Alerts: s.alerts, Active: s.active}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	tmp, err := os.CreateTemp(s.stateDir, ".state-*")
	if err != nil {
		return fmt.Errorf("create state temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close state: %w", err)
	}
	if err := os.Rename(tmpName, s.statePath()); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}

func (s *Server) buildTokenIndexLocked() {
	s.tokenIndex = map[string]string{}
	for id, node := range s.nodes {
		if node.TokenHash != "" && !node.TokenRevoked {
			s.tokenIndex[node.TokenHash] = id
		}
	}
}

func (s *Server) appendHistoryLocked(nodeID, receivedAt string, snapshot metrics.Snapshot) error {
	entry := struct {
		NodeID     string           `json:"node_id"`
		ReceivedAt string           `json:"received_at"`
		Metrics    metrics.Snapshot `json:"metrics"`
	}{NodeID: nodeID, ReceivedAt: receivedAt, Metrics: snapshot}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err := s.history.Write(append(line, '\n')); err != nil {
		return err
	}
	return nil
}

func (s *Server) readNodeHistory(nodeID string, limit int) ([]HistoryEntry, error) {
	raw, err := os.ReadFile(s.historyPath())
	if err != nil {
		if os.IsNotExist(err) {
			return []HistoryEntry{}, nil
		}
		return nil, err
	}
	entries := make([]HistoryEntry, 0)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry HistoryEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("history contains invalid JSON")
		}
		if entry.NodeID == nodeID {
			entries = append(entries, entry)
		}
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries, nil
}

func inventoryChanges(previous, current inventory.Inventory) []FieldChange {
	if previous.Hostname == "" && previous.OSName == "" && previous.Kernel == "" &&
		previous.Arch == "" && previous.CPUCount == 0 && previous.MemoryTotalBytes == nil {
		return nil
	}
	type field struct {
		name string
		old  string
		new  string
	}
	fields := []field{
		{"hostname", previous.Hostname, current.Hostname},
		{"os_name", previous.OSName, current.OSName},
		{"os_id", previous.OSID, current.OSID},
		{"os_version", previous.OSVersion, current.OSVersion},
		{"kernel", previous.Kernel, current.Kernel},
		{"arch", previous.Arch, current.Arch},
		{"cpu_count", strconv.Itoa(previous.CPUCount), strconv.Itoa(current.CPUCount)},
		{"memory_total_bytes", formatMemory(previous.MemoryTotalBytes), formatMemory(current.MemoryTotalBytes)},
	}
	changes := make([]FieldChange, 0, 2)
	for _, f := range fields {
		if f.old != f.new {
			changes = append(changes, FieldChange{Field: f.name, Previous: f.old, Current: f.new})
		}
	}
	return changes
}

func formatMemory(value *uint64) string {
	if value == nil {
		return "unknown"
	}
	return strconv.FormatUint(*value, 10)
}

func alertKey(nodeID, check string) string {
	return nodeID + "|" + check
}
