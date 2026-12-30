package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendVerifyAndReadLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	entries := []Entry{
		{Timestamp: "2026-12-30T12:00:00Z", Actor: "admin", Action: "node.create", NodeID: "n1", Detail: "host"},
		{Timestamp: "2026-12-30T12:00:01Z", Actor: "agent", Action: "alert.firing", NodeID: "n1", Detail: "memory"},
		{Timestamp: "2026-12-30T12:00:02Z", Actor: "operator", Action: "alert.ack", NodeID: "n1", Detail: "seen"},
	}
	for _, entry := range entries {
		if err := logger.Append(entry.Timestamp, entry.Actor, entry.Action, entry.NodeID, entry.Detail); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	count, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if count != 3 {
		t.Fatalf("count=%d want 3", count)
	}
	got, err := Read(path, 2)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(got) != 2 || got[0].Seq != 2 || got[1].Action != "alert.ack" {
		t.Fatalf("unexpected tail: %+v", got)
	}
}

func TestTamperAndBrokenChainFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := logger.Append("2026-12-30T12:00:00Z", "admin", "node.create", "n1", "host"); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"action":"node.create"`, `"action":"node.delete"`, 1)
	if tampered == string(raw) {
		t.Fatal("tamper replacement did not match")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(path); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("Verify tampered error=%v, want hash mismatch", err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("Open accepted a tampered chain")
	}
}
