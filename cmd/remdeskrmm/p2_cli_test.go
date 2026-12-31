package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nikbibamon/remdeskrmm/internal/patchinv"
	"github.com/nikbibamon/remdeskrmm/internal/runbook"
)

func writeP2File(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeP2Fixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const p2RunbookPolicy = `{
  "schema":"remdeskrmm/runbook-policy/v1",
  "runbooks":[
    {"id":"nginx-check","description":"Validate nginx","argv":["/usr/bin/nginx","-t"],"groups":["web"],"timeout_seconds":30}
  ]
}`

const p2Targets = `{
  "schema":"remdeskrmm/targets/v1",
  "targets":[
    {"id":"web-2","groups":["web"]},
    {"id":"web-1","groups":["web"]},
    {"id":"db-1","groups":["db"]}
  ]
}`

func TestPatchesCLI(t *testing.T) {
	root := t.TempDir()
	writeP2Fixture(t, root, "var/lib/dpkg/status", "Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.18.0-6\n")
	writeP2Fixture(t, root, "var/lib/apt/lists/example_Packages", "Package: nginx\nVersion: 1.18.0-7\nArchitecture: amd64\n")
	code, stdout, stderr := runCLI("patches", "-root", root)
	if code != exitOK || stderr != "" {
		t.Fatalf("patches code=%d stderr=%q stdout=%s", code, stderr, stdout)
	}
	var summary patchinv.Summary
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatalf("patches JSON: %v (%s)", err, stdout)
	}
	if summary.Schema != patchinv.Schema || summary.Status != patchinv.StatusOK || summary.UpdateCount != 1 ||
		len(summary.UpdatesAvailable) != 1 || summary.UpdatesAvailable[0].Package != "nginx" {
		t.Fatalf("summary=%+v", summary)
	}

	missing := filepath.Join(t.TempDir(), "missing")
	code, stdout, stderr = runCLI("patches", "-root", missing)
	if code != exitError || stderr != "" {
		t.Fatalf("missing patches code=%d stderr=%q", code, stderr)
	}
	var unknown patchinv.Summary
	if err := json.Unmarshal([]byte(stdout), &unknown); err != nil || unknown.Status != patchinv.StatusUnknown || len(unknown.Errors) == 0 {
		t.Fatalf("unknown summary=%+v err=%v out=%s", unknown, err, stdout)
	}
}

func TestRunbookCLIValidateAndDryRun(t *testing.T) {
	policy := writeP2File(t, "runbooks.json", p2RunbookPolicy)
	targets := writeP2File(t, "targets.json", p2Targets)

	code, stdout, stderr := runCLI("runbook", "validate", "-policy", policy)
	if code != exitOK || stderr != "" {
		t.Fatalf("validate code=%d stderr=%q stdout=%s", code, stderr, stdout)
	}
	var check struct {
		Schema   string `json:"schema"`
		Valid    bool   `json:"valid"`
		Runbooks int    `json:"runbooks"`
	}
	if err := json.Unmarshal([]byte(stdout), &check); err != nil || !check.Valid || check.Runbooks != 1 {
		t.Fatalf("validate output=%s err=%v", stdout, err)
	}

	noStop := filepath.Join(t.TempDir(), "STOP")
	code, stdout, stderr = runCLI("runbook", "dry-run", "-policy", policy, "-runbook", "nginx-check", "-targets", targets, "-stop-file", noStop)
	if code != exitOK || stderr != "" {
		t.Fatalf("dry-run code=%d stderr=%q stdout=%s", code, stderr, stdout)
	}
	var plan runbook.Plan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
		t.Fatalf("plan JSON: %v (%s)", err, stdout)
	}
	if plan.Schema != runbook.PlanSchema || plan.Mode != "dry-run" || plan.Executed || plan.Stopped || len(plan.Nodes) != 3 {
		t.Fatalf("plan=%+v", plan)
	}
	if plan.Nodes[0].NodeID != "db-1" || plan.Nodes[0].Status != runbook.StatusSkippedGroup ||
		plan.Nodes[1].NodeID != "web-1" || plan.Nodes[1].Status != runbook.StatusPlanned ||
		plan.Nodes[2].NodeID != "web-2" || plan.Nodes[2].Status != runbook.StatusPlanned {
		t.Fatalf("plan nodes=%+v", plan.Nodes)
	}
	if plan.Summary.Planned != 2 || plan.Summary.SkippedGroupMismatch != 1 {
		t.Fatalf("plan summary=%+v", plan.Summary)
	}

	stop := writeP2File(t, "STOP", "stop")
	code, stdout, stderr = runCLI("runbook", "dry-run", "-policy", policy, "-runbook", "nginx-check", "-targets", targets, "-stop-file", stop)
	if code != exitOK || stderr != "" {
		t.Fatalf("STOP dry-run code=%d stderr=%q", code, stderr)
	}
	var stopped runbook.Plan
	if err := json.Unmarshal([]byte(stdout), &stopped); err != nil || !stopped.Stopped || stopped.Summary.BlockedStop != 3 || stopped.Summary.Planned != 0 {
		t.Fatalf("STOP plan=%+v err=%v", stopped, err)
	}

	ledger := writeP2File(t, "ledger.json", `{"schema":"remdeskrmm/runbook-ledger/v1","applied":["`+plan.Nodes[1].IdempotencyKey+`"]}`)
	code, stdout, stderr = runCLI("runbook", "dry-run", "-policy", policy, "-runbook", "nginx-check", "-targets", targets, "-stop-file", noStop, "-applied-file", ledger)
	if code != exitOK || stderr != "" {
		t.Fatalf("idempotent dry-run code=%d stderr=%q", code, stderr)
	}
	var applied runbook.Plan
	if err := json.Unmarshal([]byte(stdout), &applied); err != nil || applied.Nodes[1].Status != runbook.StatusSkippedApplied ||
		applied.Nodes[2].Status != runbook.StatusPlanned || applied.Summary.SkippedAlreadyApplied != 1 {
		t.Fatalf("idempotent plan=%+v err=%v", applied, err)
	}

	if code, _, _ := runCLI("runbook", "dry-run", "-policy", policy, "-runbook", "unknown", "-targets", targets, "-stop-file", noStop); code != exitError {
		t.Fatalf("unknown runbook code=%d, want exit 2", code)
	}
	if code, _, _ := runCLI("runbook", "dry-run", "-policy", policy, "-runbook", "nginx-check", "-targets", targets, "-argv", "/bin/sh"); code != exitError {
		t.Fatalf("arbitrary argv flag accepted, code=%d", code)
	}
	if code, _, _ := runCLI("runbook", "validate", "-policy", writeP2File(t, "bad.json", `{"schema":"wrong"}`)); code != exitError {
		t.Fatalf("invalid policy code=%d, want exit 2", code)
	}

	code, stdout, stderr = runCLI("help")
	if code != exitOK || stderr != "" || !strings.Contains(stdout, "patches") || !strings.Contains(stdout, "runbook") {
		t.Fatalf("help missing new commands: %s", stdout)
	}
}
