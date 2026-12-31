package controlplane

import (
	"net/http"

	"github.com/nikbibamon/remdeskrmm/internal/auditlog"
	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
	"github.com/nikbibamon/remdeskrmm/internal/stop"
)

const (
	statusSchema   = "remdeskrmm/status/v1"
	runbooksSchema = "remdeskrmm/runbooks/v1"
)

type statusOutput struct {
	Schema            string `json:"schema"`
	Status            string `json:"status"`
	StopActive        bool   `json:"stop_active"`
	NodesTotal        int    `json:"nodes_total"`
	NodesOnline       int    `json:"nodes_online"`
	AlertsFiring      int    `json:"alerts_firing"`
	RunbookPolicies   int    `json:"runbook_policies"`
	PatchKnownNodes   int    `json:"patch_known_nodes"`
	PatchUnknownNodes int    `json:"patch_unknown_nodes"`
	PatchUpdatesTotal int    `json:"patch_updates_total"`
	AuditValid        bool   `json:"audit_valid"`
	AuditEntries      int    `json:"audit_entries"`
	ServerTime        string `json:"server_time"`
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stopActive := stop.Active(s.stopFile)
	online := 0
	patchKnown := 0
	patchUnknown := 0
	patchUpdates := 0
	for _, node := range s.nodes {
		if s.nodeViewLocked(node).Status == "online" {
			online++
		}
		if node.LatestPatches != nil && node.LatestPatches.Status == patchinv.StatusOK {
			patchKnown++
			patchUpdates += node.LatestPatches.UpdateCount
		} else {
			patchUnknown++
		}
	}
	firing := 0
	for _, alert := range s.alerts {
		if alert.Status == "firing" {
			firing++
		}
	}
	auditEntries, auditErr := auditlog.Verify(s.auditPath)
	runbooks := 0
	if s.runbookCfg != nil {
		runbooks = len(s.runbookCfg.Runbooks)
	}
	status := "ok"
	if stopActive {
		status = "stopped"
	}
	writeJSON(w, http.StatusOK, statusOutput{
		Schema:            statusSchema,
		Status:            status,
		StopActive:        stopActive,
		NodesTotal:        len(s.nodes),
		NodesOnline:       online,
		AlertsFiring:      firing,
		RunbookPolicies:   runbooks,
		PatchKnownNodes:   patchKnown,
		PatchUnknownNodes: patchUnknown,
		PatchUpdatesTotal: patchUpdates,
		AuditValid:        auditErr == nil,
		AuditEntries:      auditEntries,
		ServerTime:        s.nowTimeString(),
	})
}

type runbookView struct {
	ID             string   `json:"id"`
	Description    string   `json:"description,omitempty"`
	Argv           []string `json:"argv"`
	Groups         []string `json:"groups"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type runbooksOutput struct {
	Schema     string        `json:"schema"`
	StopActive bool          `json:"stop_active"`
	Runbooks   []runbookView `json:"runbooks"`
}

func (s *Server) handleListRunbooks(w http.ResponseWriter, _ *http.Request) {
	views := make([]runbookView, 0)
	if s.runbookCfg != nil {
		for _, rb := range s.runbookCfg.Runbooks {
			views = append(views, runbookView{
				ID:             rb.ID,
				Description:    rb.Description,
				Argv:           append([]string(nil), rb.Argv...),
				Groups:         append([]string(nil), rb.Groups...),
				TimeoutSeconds: rb.TimeoutSeconds,
			})
		}
	}
	writeJSON(w, http.StatusOK, runbooksOutput{
		Schema:     runbooksSchema,
		StopActive: stop.Active(s.stopFile),
		Runbooks:   views,
	})
}

func patchSummaryFields(summary *patchinv.Summary) (string, *int) {
	if summary == nil {
		return "", nil
	}
	if summary.Status != patchinv.StatusOK {
		return summary.Status, nil
	}
	count := summary.UpdateCount
	return summary.Status, &count
}
