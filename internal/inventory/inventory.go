// Package inventory collects static host information for RMM reporting.
package inventory

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/nikbibamon/remdeskrmm/internal/procfs"
)

// Inventory is the versioned JSON payload describing a host.
type Inventory struct {
	Hostname         string   `json:"hostname,omitempty"`
	OSName           string   `json:"os_name,omitempty"`
	OSID             string   `json:"os_id,omitempty"`
	OSVersion        string   `json:"os_version,omitempty"`
	Kernel           string   `json:"kernel,omitempty"`
	Arch             string   `json:"arch"`
	CPUCount         int      `json:"cpu_count"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	Errors           []string `json:"errors,omitempty"`
}

type osRelease struct {
	name      string
	id        string
	versionID string
}

// Collect reads host inventory from procDir and osReleasePath. Unavailable
// fields stay empty and are listed in Errors.
func Collect(procDir, osReleasePath string) Inventory {
	inv := Inventory{
		Arch:     runtime.GOARCH,
		CPUCount: runtime.NumCPU(),
	}
	if hostname, err := os.Hostname(); err != nil {
		inv.Errors = append(inv.Errors, "hostname: "+err.Error())
	} else {
		inv.Hostname = hostname
	}
	if info, err := readOSRelease(osReleasePath); err != nil {
		inv.Errors = append(inv.Errors, "os-release: "+err.Error())
	} else {
		inv.OSName = info.name
		inv.OSID = info.id
		inv.OSVersion = info.versionID
	}
	if procDir == "" {
		inv.Errors = append(inv.Errors, "proc dir is empty")
	} else {
		kernelPath := filepath.Join(procDir, "sys", "kernel", "osrelease")
		if raw, err := os.ReadFile(kernelPath); err != nil {
			inv.Errors = append(inv.Errors, "kernel: "+err.Error())
		} else if kernel := strings.TrimSpace(string(raw)); kernel == "" {
			inv.Errors = append(inv.Errors, "kernel: empty osrelease")
		} else {
			inv.Kernel = kernel
		}
		memPath := filepath.Join(procDir, "meminfo")
		values, err := procfs.ReadMeminfo(memPath)
		if err != nil {
			inv.Errors = append(inv.Errors, "meminfo: "+err.Error())
		} else if total, ok := values["MemTotal"]; !ok {
			inv.Errors = append(inv.Errors, "meminfo: MemTotal missing")
		} else {
			inv.MemoryTotalBytes = &total
		}
	}
	return inv
}

func readOSRelease(path string) (osRelease, error) {
	if path == "" {
		return osRelease{}, fmt.Errorf("path is empty")
	}
	file, err := os.Open(path)
	if err != nil {
		return osRelease{}, err
	}
	defer file.Close()

	var info osRelease
	var name string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = trimQuotes(strings.TrimSpace(value))
		switch strings.TrimSpace(key) {
		case "PRETTY_NAME":
			info.name = value
		case "NAME":
			name = value
		case "ID":
			info.id = value
		case "VERSION_ID":
			info.versionID = value
		}
	}
	if err := scanner.Err(); err != nil {
		return osRelease{}, err
	}
	if info.name == "" {
		info.name = name
	}
	if info.name == "" && info.id == "" && info.versionID == "" {
		return osRelease{}, fmt.Errorf("no os-release fields found")
	}
	return info, nil
}

func trimQuotes(value string) string {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
		return strings.Trim(value, string(value[0]))
	}
	return value
}
