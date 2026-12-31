package controlplane

import (
	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
)

// Node is the persisted control-plane record for one host. TokenHash is never
// returned by the HTTP API.
type Node struct {
	ID               string               `json:"id"`
	Name             string               `json:"name,omitempty"`
	Labels           map[string]string    `json:"labels,omitempty"`
	TokenHash        string               `json:"token_hash"`
	TokenRevoked     bool                 `json:"token_revoked,omitempty"`
	CreatedAt        string               `json:"created_at"`
	LastSeen         string               `json:"last_seen,omitempty"`
	LatestMetrics    *metrics.Snapshot    `json:"latest_metrics,omitempty"`
	LatestInventory  *inventory.Inventory `json:"latest_inventory,omitempty"`
	LatestPatches    *patchinv.Summary    `json:"latest_patches,omitempty"`
	InventoryChanges []FieldChange        `json:"inventory_changes,omitempty"`
}

// FieldChange records one inventory field that changed between heartbeats.
type FieldChange struct {
	Field    string `json:"field"`
	Previous string `json:"previous,omitempty"`
	Current  string `json:"current,omitempty"`
}

// Alert is a threshold transition for one node and one policy check.
type Alert struct {
	ID         string   `json:"id"`
	NodeID     string   `json:"node_id"`
	Check      string   `json:"check"`
	Status     string   `json:"status"` // firing or resolved
	Value      *float64 `json:"value"`
	Threshold  float64  `json:"threshold"`
	Detail     string   `json:"detail,omitempty"`
	StartedAt  string   `json:"started_at"`
	ResolvedAt string   `json:"resolved_at,omitempty"`
	AckedAt    string   `json:"acked_at,omitempty"`
	AckedBy    string   `json:"acked_by,omitempty"`
}

// NodeView is the public (token-free) projection of a node.
type NodeView struct {
	ID               string               `json:"id"`
	Name             string               `json:"name,omitempty"`
	Labels           map[string]string    `json:"labels,omitempty"`
	CreatedAt        string               `json:"created_at"`
	LastSeen         string               `json:"last_seen,omitempty"`
	Status           string               `json:"status"`
	LatestMetrics    *metrics.Snapshot    `json:"latest_metrics,omitempty"`
	LatestInventory  *inventory.Inventory `json:"latest_inventory,omitempty"`
	LatestPatches    *patchinv.Summary    `json:"latest_patches,omitempty"`
	InventoryChanges []FieldChange        `json:"inventory_changes,omitempty"`
	ActiveAlerts     int                  `json:"active_alerts"`
}

type NodeSummary struct {
	ID           string            `json:"id"`
	Name         string            `json:"name,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	CreatedAt    string            `json:"created_at"`
	LastSeen     string            `json:"last_seen,omitempty"`
	Status       string            `json:"status"`
	ActiveAlerts int               `json:"active_alerts"`
	PatchStatus  string            `json:"patch_status,omitempty"`
	PatchUpdates *int              `json:"patch_updates,omitempty"`
}

type HistoryEntry struct {
	NodeID     string           `json:"node_id"`
	ReceivedAt string           `json:"received_at"`
	Metrics    metrics.Snapshot `json:"metrics"`
}

type stateFile struct {
	Nodes  map[string]*Node  `json:"nodes"`
	Alerts map[string]*Alert `json:"alerts"`
	Active map[string]string `json:"active"`
}
