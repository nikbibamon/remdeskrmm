package stop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActive(t *testing.T) {
	if Active("") {
		t.Fatal("empty path must not be active")
	}
	missing := filepath.Join(t.TempDir(), "STOP")
	if Active(missing) {
		t.Fatal("missing STOP file must not be active")
	}
	if err := os.WriteFile(missing, []byte("stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !Active(missing) {
		t.Fatal("existing STOP file must be active")
	}
}
