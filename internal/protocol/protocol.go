// Package protocol defines the versioned wire types shared by the agent and
// the control plane.
package protocol

import (
	"github.com/nikbibamon/remdeskrmm/internal/inventory"
	"github.com/nikbibamon/remdeskrmm/internal/metrics"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
)

const (
	HeartbeatSchema = "remdeskrmm/heartbeat/v1"
	AckSchema       = "remdeskrmm/heartbeat_ack/v1"
)

// Heartbeat is sent by an agent to the control plane over HTTPS.
type Heartbeat struct {
	Schema    string              `json:"schema"`
	NodeID    string              `json:"node_id"`
	SentAt    string              `json:"sent_at"`
	Inventory inventory.Inventory `json:"inventory"`
	Metrics   metrics.Snapshot    `json:"metrics"`
	Patches   *patchinv.Summary   `json:"patches,omitempty"`
}

// HeartbeatAck is the control plane's response to an accepted heartbeat.
type HeartbeatAck struct {
	Schema     string `json:"schema"`
	Accepted   bool   `json:"accepted"`
	ServerTime string `json:"server_time"`
}
