// Package stop checks the local STOP file latch. A missing file means no
// stop; a present file means stop is active. Any stat error other than
// not-exist is treated as active (fail closed).
package stop

import "os"

// Active reports whether the local STOP file is present.
func Active(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	if err == nil {
		return true
	}
	return !os.IsNotExist(err)
}
