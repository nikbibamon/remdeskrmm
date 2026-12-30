// Package secretfile reads bearer token files with fail-closed permissions.
package secretfile

import (
	"fmt"
	"os"
	"strings"
)

// Read returns a non-empty token from a regular file that is not accessible to
// group or other users. Missing, empty or too-open files are rejected.
func Read(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("token file path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("token file %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("token file %s has permissions %#o; must not be group/other accessible", path, perm)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return token, nil
}
