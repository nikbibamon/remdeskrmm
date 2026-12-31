package agent

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
)

func TestRunOnceSendsOptionalPatchSummary(t *testing.T) {
	capture := &captureServer{}
	tlsSrv := httptest.NewTLSServer(capture.handler(t, "node-token"))
	defer tlsSrv.Close()
	tokenFile := writePrivate(t, "node-token\n")
	caFile := writeCert(t, tlsSrv.Certificate())
	a, err := New(Config{
		ServerURL: tlsSrv.URL,
		NodeID:    "web-1",
		TokenFile: tokenFile,
		CAFile:    caFile,
		QueueFile: filepath.Join(t.TempDir(), "queue.jsonl"),
		Collect:   testCollector(),
		CollectPatches: func() patchinv.Summary {
			return patchinv.Summary{
				Schema:            patchinv.Schema,
				CollectedAt:       "2026-12-31T11:00:00Z",
				Status:            patchinv.StatusOK,
				Manager:           patchinv.ManagerAPT,
				InstalledPackages: 4,
				UpdateCount:       1,
				UpdatesAvailable: []patchinv.Update{{
					Package: "nginx", Architecture: "amd64",
					InstalledVersion: "1.18.0-6", AvailableVersion: "1.18.0-7",
				}},
			}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := a.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	calls := capture.snapshot()
	if len(calls) != 1 || calls[0].Patches == nil {
		t.Fatalf("heartbeat patches missing: %+v", calls)
	}
	if calls[0].Patches.Schema != patchinv.Schema || calls[0].Patches.Status != patchinv.StatusOK || calls[0].Patches.UpdateCount != 1 {
		t.Fatalf("patches=%+v", calls[0].Patches)
	}
}
