package runbook

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const validPolicyJSON = `{
  "schema":"remdeskrmm/runbook-policy/v1",
  "runbooks":[
    {"id":"nginx-check","description":"Validate nginx config","argv":["/usr/bin/nginx","-t"],"groups":["web","prod"],"timeout_seconds":30},
    {"id":"disk-check","argv":["/usr/bin/df","-h"],"groups":["db"]}
  ]
}`

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadValidPolicy(t *testing.T) *Policy {
	t.Helper()
	cfg, err := LoadPolicy(writeTestFile(t, "runbooks.json", validPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	return cfg
}

func TestLoadPolicyValidation(t *testing.T) {
	cfg := loadValidPolicy(t)
	if len(cfg.Runbooks) != 2 {
		t.Fatalf("runbooks = %d, want 2", len(cfg.Runbooks))
	}
	if cfg.Runbooks[0].TimeoutSeconds != 30 {
		t.Fatalf("timeout = %d, want 30", cfg.Runbooks[0].TimeoutSeconds)
	}
	if cfg.Runbooks[1].TimeoutSeconds != DefaultTimeoutSeconds {
		t.Fatalf("default timeout = %d, want %d", cfg.Runbooks[1].TimeoutSeconds, DefaultTimeoutSeconds)
	}
	if !reflect.DeepEqual(cfg.Runbooks[0].Groups, []string{"prod", "web"}) {
		t.Fatalf("groups not normalized: %v", cfg.Runbooks[0].Groups)
	}

	cases := []struct {
		name string
		body string
		want string
	}{
		{"duplicate key", `{"schema":"remdeskrmm/runbook-policy/v1","schema":"x","runbooks":[]}`, "duplicate key"},
		{"unknown field", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[],"extra":1}`, "unknown field"},
		{"bad schema", `{"schema":"other/v1","runbooks":[{"id":"a","argv":["/bin/true"],"groups":["web"]}]}`, "schema"},
		{"no runbooks", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[]}`, "no runbooks"},
		{"duplicate id", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true"],"groups":["web"]},{"id":"a","argv":["/bin/false"],"groups":["web"]}]}`, "duplicate runbook id"},
		{"relative argv", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["true"],"groups":["web"]}]}`, "absolute clean path"},
		{"dirty argv", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/usr/bin/../bin/true"],"groups":["web"]}]}`, "absolute clean path"},
		{"empty arg", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true",""],"groups":["web"]}]}`, "empty"},
		{"control arg", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true","x\ny"],"groups":["web"]}]}`, "control"},
		{"no groups", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true"],"groups":[]}]}`, "at least one group"},
		{"bad group", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true"],"groups":["Web"]}]}`, "invalid group"},
		{"duplicate group", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true"],"groups":["web","web"]}]}`, "duplicate group"},
		{"bad timeout", `{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[{"id":"a","argv":["/bin/true"],"groups":["web"],"timeout_seconds":3601}]}`, "timeout_seconds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadPolicy(writeTestFile(t, "policy.json", tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestPlanRunbookSequentialDryRun(t *testing.T) {
	cfg := loadValidPolicy(t)
	targets := []Target{
		{ID: "web-2", Groups: []string{"web"}},
		{ID: "web-1", Groups: []string{"prod", "web"}},
		{ID: "db-1", Groups: []string{"db"}},
	}
	plan, err := PlanRunbook(cfg, "nginx-check", targets, nil, false, "2026-12-31T11:00:00Z")
	if err != nil {
		t.Fatalf("PlanRunbook: %v", err)
	}
	if plan.Schema != PlanSchema || plan.Mode != "dry-run" || plan.Executed || plan.Stopped {
		t.Fatalf("unexpected plan header: %+v", plan)
	}
	if len(plan.Nodes) != 3 || plan.Summary.Total != 3 || plan.Summary.Planned != 2 || plan.Summary.SkippedGroupMismatch != 1 {
		t.Fatalf("unexpected nodes/summary: %+v %+v", plan.Nodes, plan.Summary)
	}
	if plan.Nodes[0].NodeID != "db-1" || plan.Nodes[0].Step != 1 || plan.Nodes[0].Status != StatusSkippedGroup || plan.Nodes[0].Reason == "" {
		t.Fatalf("node 0 = %+v", plan.Nodes[0])
	}
	if plan.Nodes[1].NodeID != "web-1" || plan.Nodes[1].Status != StatusPlanned {
		t.Fatalf("node 1 = %+v", plan.Nodes[1])
	}
	if plan.Nodes[2].NodeID != "web-2" || plan.Nodes[2].Status != StatusPlanned {
		t.Fatalf("node 2 = %+v", plan.Nodes[2])
	}
	if plan.Nodes[1].IdempotencyKey == "" || plan.Nodes[1].IdempotencyKey == plan.Nodes[2].IdempotencyKey {
		t.Fatalf("idempotency keys not node-bound: %+v", plan.Nodes)
	}
	again, err := PlanRunbook(cfg, "nginx-check", targets, nil, false, "2026-12-31T11:00:00Z")
	if err != nil {
		t.Fatalf("second PlanRunbook: %v", err)
	}
	if !reflect.DeepEqual(plan, again) {
		t.Fatalf("plan is not deterministic:\n%+v\n%+v", plan, again)
	}
}

func TestPlanStopHasPriority(t *testing.T) {
	cfg := loadValidPolicy(t)
	targets := []Target{{ID: "web-1", Groups: []string{"web"}}, {ID: "db-1", Groups: []string{"db"}}}
	plan, err := PlanRunbook(cfg, "nginx-check", targets, nil, true, "2026-12-31T11:00:00Z")
	if err != nil {
		t.Fatalf("PlanRunbook: %v", err)
	}
	if !plan.StopActive || !plan.Stopped || plan.Executed || plan.Summary.Planned != 0 || plan.Summary.BlockedStop != 2 {
		t.Fatalf("STOP did not block all nodes: %+v", plan)
	}
	for _, node := range plan.Nodes {
		if node.Status != StatusBlockedStop || node.Reason == "" {
			t.Fatalf("node not blocked: %+v", node)
		}
	}
}

func TestPlanIdempotencyAndPolicyDeny(t *testing.T) {
	cfg := loadValidPolicy(t)
	targets := []Target{{ID: "web-1", Groups: []string{"web"}}, {ID: "web-2", Groups: []string{"web"}}}
	argv := cfg.Runbooks[0].Argv
	applied := map[string]bool{IdempotencyKey("nginx-check", "web-2", argv): true}
	plan, err := PlanRunbook(cfg, "nginx-check", targets, applied, false, "")
	if err != nil {
		t.Fatalf("PlanRunbook: %v", err)
	}
	if plan.Nodes[0].Status != StatusPlanned || plan.Nodes[1].Status != StatusSkippedApplied || plan.Summary.SkippedAlreadyApplied != 1 || plan.Summary.Planned != 1 {
		t.Fatalf("idempotency statuses wrong: %+v", plan)
	}
	if _, err := PlanRunbook(cfg, "not-in-policy", targets, nil, false, ""); err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
		t.Fatalf("unknown runbook err=%v, want policy denial", err)
	}
	if IdempotencyKey("nginx-check", "web-1", []string{"/usr/bin/nginx", "-t"}) == IdempotencyKey("nginx-check", "web-1", []string{"/usr/bin/nginx", "-T"}) {
		t.Fatal("idempotency key must change when argv changes")
	}
}

func TestTargetsAndLedgerLoading(t *testing.T) {
	validTargets := `{"schema":"remdeskrmm/targets/v1","targets":[{"id":"web-1","groups":["web"]}]}`
	if targets, err := LoadTargets(writeTestFile(t, "targets.json", validTargets)); err != nil || len(targets) != 1 {
		t.Fatalf("LoadTargets = %+v, err=%v", targets, err)
	}
	for name, body := range map[string]string{
		"dup":  `{"schema":"remdeskrmm/targets/v1","targets":[{"id":"web-1","groups":["web"]},{"id":"web-1","groups":["db"]}]}`,
		"bad":  `{"schema":"remdeskrmm/targets/v1","targets":[{"id":"bad id","groups":["web"]}]}`,
		"none": `{"schema":"remdeskrmm/targets/v1","targets":[]}`,
	} {
		if _, err := LoadTargets(writeTestFile(t, name+".json", body)); err == nil {
			t.Fatalf("%s targets unexpectedly valid", name)
		}
	}
	ledger := `{"schema":"remdeskrmm/runbook-ledger/v1","applied":["sha256:abc"]}`
	applied, err := LoadApplied(writeTestFile(t, "ledger.json", ledger))
	if err != nil || !applied["sha256:abc"] {
		t.Fatalf("LoadApplied = %v, err=%v", applied, err)
	}
	if _, err := LoadApplied(writeTestFile(t, "bad-ledger.json", `{"schema":"wrong","applied":[]}`)); err == nil {
		t.Fatal("wrong ledger schema accepted")
	}
}
