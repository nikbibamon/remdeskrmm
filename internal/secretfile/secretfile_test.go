package secretfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadRequiresPrivatePermissions(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Read(good)
	if err != nil {
		t.Fatalf("Read good: %v", err)
	}
	if got != "token-value" {
		t.Fatalf("token = %q, want token-value", got)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("token-value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(bad); err == nil {
		t.Fatal("expected error for group/world-readable token")
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(empty); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := Read(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing token")
	}
}
