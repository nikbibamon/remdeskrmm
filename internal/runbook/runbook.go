// Package runbook loads fixed-argv runbook policies and builds deterministic
// dry-run rollout plans. It never executes commands or opens a shell: all
// statuses are plans (planned, blocked by STOP, skipped by idempotency or
// group mismatch). Remote execution is out of scope for this package.
package runbook

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nikbibamon/remdeskrmm/internal/strictjson"
)

const (
	PolicySchema  = "remdeskrmm/runbook-policy/v1"
	TargetsSchema = "remdeskrmm/targets/v1"
	LedgerSchema  = "remdeskrmm/runbook-ledger/v1"
	PlanSchema    = "remdeskrmm/runbook_plan/v1"

	DefaultTimeoutSeconds = 30
	maxArgvLen            = 64
	maxArgBytes           = 4096

	StatusPlanned        = "planned"
	StatusBlockedStop    = "blocked_stop"
	StatusSkippedApplied = "skipped_already_applied"
	StatusSkippedGroup   = "skipped_group_mismatch"
)

var (
	runbookIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	groupPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	nodeIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Policy is the reviewed set of fixed-argv runbooks allowed to be planned.
type Policy struct {
	Schema   string    `json:"schema"`
	Runbooks []Runbook `json:"runbooks"`
}

// Runbook is one fixed-argv action assigned to one or more node groups.
type Runbook struct {
	ID             string   `json:"id"`
	Description    string   `json:"description,omitempty"`
	Argv           []string `json:"argv"`
	Groups         []string `json:"groups"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// Target identifies one node and the groups it belongs to for a dry-run.
type Target struct {
	ID     string   `json:"id"`
	Groups []string `json:"groups"`
}

// TargetsFile is the JSON input for dry-run target selection.
type TargetsFile struct {
	Schema  string   `json:"schema"`
	Targets []Target `json:"targets"`
}

// Ledger records idempotency keys already applied in earlier successful runs.
// Dry-run reads it without modifying it.
type Ledger struct {
	Schema  string   `json:"schema"`
	Applied []string `json:"applied"`
}

// NodePlan is one ordered per-node entry in a dry-run rollout plan.
type NodePlan struct {
	Step           int      `json:"step"`
	NodeID         string   `json:"node_id"`
	Groups         []string `json:"groups"`
	Status         string   `json:"status"`
	Reason         string   `json:"reason,omitempty"`
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	IdempotencyKey string   `json:"idempotency_key"`
}

// PlanSummary counts node outcomes in a dry-run plan.
type PlanSummary struct {
	Total                 int `json:"total"`
	Planned               int `json:"planned"`
	SkippedAlreadyApplied int `json:"skipped_already_applied"`
	SkippedGroupMismatch  int `json:"skipped_group_mismatch"`
	BlockedStop           int `json:"blocked_stop"`
}

// Plan is the deterministic dry-run output. Executed is always false.
type Plan struct {
	Schema      string      `json:"schema"`
	Mode        string      `json:"mode"`
	GeneratedAt string      `json:"generated_at,omitempty"`
	RunbookID   string      `json:"runbook_id"`
	Description string      `json:"description,omitempty"`
	Argv        []string    `json:"argv"`
	Groups      []string    `json:"groups"`
	StopActive  bool        `json:"stop_active"`
	Stopped     bool        `json:"stopped"`
	Executed    bool        `json:"executed"`
	Nodes       []NodePlan  `json:"nodes"`
	Summary     PlanSummary `json:"summary"`
}

// LoadPolicy parses and validates a runbook policy file. Unknown fields and
// duplicate keys are rejected (fail closed).
func LoadPolicy(path string) (*Policy, error) {
	var cfg Policy
	if err := strictjson.DecodeFile(path, &cfg); err != nil {
		return nil, fmt.Errorf("parse runbook policy: %w", err)
	}
	if err := ValidatePolicy(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidatePolicy checks schema, unique ids, fixed argv, groups and timeouts.
// It applies the default timeout and sorts groups for deterministic output.
func ValidatePolicy(cfg *Policy) error {
	if cfg == nil {
		return errors.New("runbook policy is nil")
	}
	if cfg.Schema != PolicySchema {
		return fmt.Errorf("runbook policy schema %q, want %q", cfg.Schema, PolicySchema)
	}
	if len(cfg.Runbooks) == 0 {
		return errors.New("runbook policy has no runbooks")
	}
	seenIDs := make(map[string]struct{}, len(cfg.Runbooks))
	for i := range cfg.Runbooks {
		rb := &cfg.Runbooks[i]
		if !runbookIDPattern.MatchString(rb.ID) {
			return fmt.Errorf("invalid runbook id %q", rb.ID)
		}
		if _, duplicate := seenIDs[rb.ID]; duplicate {
			return fmt.Errorf("duplicate runbook id %q", rb.ID)
		}
		seenIDs[rb.ID] = struct{}{}
		if len([]rune(rb.Description)) > 512 || strings.ContainsAny(rb.Description, "\x00\r\n") {
			return fmt.Errorf("runbook %q: invalid description", rb.ID)
		}
		if err := validateArgv(rb); err != nil {
			return fmt.Errorf("runbook %q: %w", rb.ID, err)
		}
		if len(rb.Groups) == 0 {
			return fmt.Errorf("runbook %q: at least one group is required", rb.ID)
		}
		seenGroups := make(map[string]struct{}, len(rb.Groups))
		for _, group := range rb.Groups {
			if !groupPattern.MatchString(group) {
				return fmt.Errorf("runbook %q: invalid group %q", rb.ID, group)
			}
			if _, duplicate := seenGroups[group]; duplicate {
				return fmt.Errorf("runbook %q: duplicate group %q", rb.ID, group)
			}
			seenGroups[group] = struct{}{}
		}
		sort.Strings(rb.Groups)
		if rb.TimeoutSeconds == 0 {
			rb.TimeoutSeconds = DefaultTimeoutSeconds
		}
		if rb.TimeoutSeconds < 1 || rb.TimeoutSeconds > 3600 {
			return fmt.Errorf("runbook %q: timeout_seconds must be 1..3600", rb.ID)
		}
	}
	return nil
}

func validateArgv(rb *Runbook) error {
	if len(rb.Argv) == 0 || len(rb.Argv) > maxArgvLen {
		return fmt.Errorf("argv must contain 1..%d arguments", maxArgvLen)
	}
	total := 0
	for i, arg := range rb.Argv {
		if arg == "" {
			return fmt.Errorf("argv[%d] is empty", i)
		}
		if strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("argv[%d] contains control characters", i)
		}
		total += len(arg)
		if total > maxArgBytes {
			return fmt.Errorf("argv exceeds %d bytes", maxArgBytes)
		}
	}
	if !filepath.IsAbs(rb.Argv[0]) || filepath.Clean(rb.Argv[0]) != rb.Argv[0] {
		return fmt.Errorf("argv[0] must be an absolute clean path, got %q", rb.Argv[0])
	}
	return nil
}

// LoadTargets parses and validates a dry-run targets file.
func LoadTargets(path string) ([]Target, error) {
	var tf TargetsFile
	if err := strictjson.DecodeFile(path, &tf); err != nil {
		return nil, fmt.Errorf("parse targets: %w", err)
	}
	if tf.Schema != TargetsSchema {
		return nil, fmt.Errorf("targets schema %q, want %q", tf.Schema, TargetsSchema)
	}
	if len(tf.Targets) == 0 {
		return nil, errors.New("targets list is empty")
	}
	if err := validateTargets(tf.Targets); err != nil {
		return nil, err
	}
	return tf.Targets, nil
}

func validateTargets(targets []Target) error {
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if !nodeIDPattern.MatchString(target.ID) {
			return fmt.Errorf("invalid node id %q", target.ID)
		}
		if _, duplicate := seen[target.ID]; duplicate {
			return fmt.Errorf("duplicate node id %q", target.ID)
		}
		seen[target.ID] = struct{}{}
		groups := make(map[string]struct{}, len(target.Groups))
		for _, group := range target.Groups {
			if !groupPattern.MatchString(group) {
				return fmt.Errorf("node %q: invalid group %q", target.ID, group)
			}
			if _, duplicate := groups[group]; duplicate {
				return fmt.Errorf("node %q: duplicate group %q", target.ID, group)
			}
			groups[group] = struct{}{}
		}
	}
	return nil
}

// LoadApplied reads an idempotency ledger if path is non-empty.
func LoadApplied(path string) (map[string]bool, error) {
	applied := map[string]bool{}
	if path == "" {
		return applied, nil
	}
	var ledger Ledger
	if err := strictjson.DecodeFile(path, &ledger); err != nil {
		return nil, fmt.Errorf("parse applied ledger: %w", err)
	}
	if ledger.Schema != LedgerSchema {
		return nil, fmt.Errorf("ledger schema %q, want %q", ledger.Schema, LedgerSchema)
	}
	for _, key := range ledger.Applied {
		if key == "" || strings.TrimSpace(key) != key {
			return nil, errors.New("ledger contains an empty or malformed key")
		}
		applied[key] = true
	}
	return applied, nil
}

// IdempotencyKey binds a runbook id, node id and fixed argv into one stable
// key. A changed argv changes the key, so a new policy cannot be skipped as
// already applied.
func IdempotencyKey(runbookID, nodeID string, argv []string) string {
	h := sha256.New()
	h.Write([]byte("remdeskrmm/runbook/v1"))
	h.Write([]byte{0})
	h.Write([]byte(runbookID))
	h.Write([]byte{0})
	h.Write([]byte(nodeID))
	for _, arg := range argv {
		h.Write([]byte{0})
		h.Write([]byte(arg))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// PlanRunbook builds a deterministic sequential dry-run plan. STOP has
// priority over every node and idempotency; no command is executed.
func PlanRunbook(policy *Policy, runbookID string, targets []Target, applied map[string]bool, stopActive bool, generatedAt string) (Plan, error) {
	if policy == nil {
		return Plan{}, errors.New("policy is nil")
	}
	if err := ValidatePolicy(policy); err != nil {
		return Plan{}, err
	}
	if len(targets) == 0 {
		return Plan{}, errors.New("targets list is empty")
	}
	if err := validateTargets(targets); err != nil {
		return Plan{}, err
	}
	var rb *Runbook
	for i := range policy.Runbooks {
		if policy.Runbooks[i].ID == runbookID {
			rb = &policy.Runbooks[i]
			break
		}
	}
	if rb == nil {
		return Plan{}, fmt.Errorf("runbook %q is not allowed by policy", runbookID)
	}
	ordered := make([]Target, len(targets))
	copy(ordered, targets)
	for i := range ordered {
		groups := append([]string(nil), ordered[i].Groups...)
		sort.Strings(groups)
		ordered[i].Groups = groups
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	runGroups := append([]string(nil), rb.Groups...)
	argv := append([]string(nil), rb.Argv...)
	plan := Plan{
		Schema:      PlanSchema,
		Mode:        "dry-run",
		GeneratedAt: generatedAt,
		RunbookID:   rb.ID,
		Description: rb.Description,
		Argv:        argv,
		Groups:      runGroups,
		StopActive:  stopActive,
		Stopped:     stopActive,
		Executed:    false,
		Nodes:       make([]NodePlan, 0, len(ordered)),
	}
	groupSet := make(map[string]struct{}, len(rb.Groups))
	for _, group := range rb.Groups {
		groupSet[group] = struct{}{}
	}
	for i, target := range ordered {
		key := IdempotencyKey(rb.ID, target.ID, argv)
		status := StatusPlanned
		reason := ""
		switch {
		case stopActive:
			status = StatusBlockedStop
			reason = "local STOP is active"
		case !targetMatchesGroup(target.Groups, groupSet):
			status = StatusSkippedGroup
			reason = "node groups do not match runbook groups"
		case applied[key]:
			status = StatusSkippedApplied
			reason = "idempotency key already applied"
		}
		plan.Nodes = append(plan.Nodes, NodePlan{
			Step:           i + 1,
			NodeID:         target.ID,
			Groups:         target.Groups,
			Status:         status,
			Reason:         reason,
			Argv:           argv,
			TimeoutSeconds: rb.TimeoutSeconds,
			IdempotencyKey: key,
		})
		plan.Summary.Total++
		switch status {
		case StatusPlanned:
			plan.Summary.Planned++
		case StatusSkippedApplied:
			plan.Summary.SkippedAlreadyApplied++
		case StatusSkippedGroup:
			plan.Summary.SkippedGroupMismatch++
		case StatusBlockedStop:
			plan.Summary.BlockedStop++
		}
	}
	return plan, nil
}

func targetMatchesGroup(targetGroups []string, runbookGroups map[string]struct{}) bool {
	for _, group := range targetGroups {
		if _, ok := runbookGroups[group]; ok {
			return true
		}
	}
	return false
}
