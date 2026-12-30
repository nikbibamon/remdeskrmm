// Package metrics collects local Linux system metrics. Missing or unreadable
// metrics stay nil and are listed in Errors; they are never replaced with zero.
package metrics

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nikbibamon/remdeskrmm/internal/procfs"
)

// Snapshot is the versioned JSON payload emitted by the agent at one moment.
type Snapshot struct {
	CollectedAt          string   `json:"collected_at"`
	Load1                *float64 `json:"load1"`
	Load5                *float64 `json:"load5"`
	Load15               *float64 `json:"load15"`
	UptimeSeconds        *float64 `json:"uptime_seconds"`
	MemoryTotalBytes     *uint64  `json:"memory_total_bytes"`
	MemoryAvailableBytes *uint64  `json:"memory_available_bytes"`
	MemoryUsedPct        *float64 `json:"memory_used_pct"`
	DiskPath             string   `json:"disk_path,omitempty"`
	DiskTotalBytes       *uint64  `json:"disk_total_bytes"`
	DiskAvailableBytes   *uint64  `json:"disk_available_bytes"`
	DiskUsedBytes        *uint64  `json:"disk_used_bytes"`
	DiskUsedPct          *float64 `json:"disk_used_pct"`
	Processes            []string `json:"processes,omitempty"`
	ListeningPorts       []int    `json:"listening_ports,omitempty"`
	Errors               []string `json:"errors,omitempty"`
}

// Collect reads local metrics from procDir and stats diskPath. It never
// fabricates a value: an unavailable metric is nil plus an entry in Errors.
func Collect(procDir, diskPath string) Snapshot {
	snap := Snapshot{
		CollectedAt: time.Now().UTC().Format(time.RFC3339Nano),
		DiskPath:    diskPath,
	}
	if procDir == "" {
		snap.Errors = append(snap.Errors, "proc dir is empty")
	} else {
		collectLoad(&snap, filepath.Join(procDir, "loadavg"))
		collectUptime(&snap, filepath.Join(procDir, "uptime"))
		collectMemory(&snap, filepath.Join(procDir, "meminfo"))
		collectProcesses(&snap, procDir)
		collectListeningPorts(&snap, procDir)
	}
	if diskPath == "" {
		snap.Errors = append(snap.Errors, "disk path is empty")
	} else {
		collectDisk(&snap, diskPath)
	}
	return snap
}

func collectLoad(snap *Snapshot, path string) {
	load1, load5, load15, err := procfs.ReadLoadavg(path)
	if err != nil {
		snap.Errors = append(snap.Errors, "loadavg: "+err.Error())
		return
	}
	snap.Load1 = &load1
	snap.Load5 = &load5
	snap.Load15 = &load15
}

func collectUptime(snap *Snapshot, path string) {
	seconds, err := procfs.ReadUptime(path)
	if err != nil {
		snap.Errors = append(snap.Errors, "uptime: "+err.Error())
		return
	}
	snap.UptimeSeconds = &seconds
}

func collectMemory(snap *Snapshot, path string) {
	values, err := procfs.ReadMeminfo(path)
	if err != nil {
		snap.Errors = append(snap.Errors, "meminfo: "+err.Error())
		return
	}
	total, hasTotal := values["MemTotal"]
	available, hasAvailable := values["MemAvailable"]
	if !hasTotal {
		snap.Errors = append(snap.Errors, "meminfo: MemTotal missing")
	}
	if !hasAvailable {
		snap.Errors = append(snap.Errors, "meminfo: MemAvailable missing")
	}
	if hasTotal {
		snap.MemoryTotalBytes = &total
	}
	if hasAvailable {
		snap.MemoryAvailableBytes = &available
	}
	if !hasTotal || !hasAvailable {
		return
	}
	if total == 0 {
		snap.Errors = append(snap.Errors, "meminfo: MemTotal is zero")
		return
	}
	if available > total {
		snap.Errors = append(snap.Errors, fmt.Sprintf("meminfo: MemAvailable (%d) exceeds MemTotal (%d)", available, total))
		return
	}
	used := total - available
	pct := percent(used, total)
	snap.MemoryUsedPct = &pct
}

func collectDisk(snap *Snapshot, path string) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		snap.Errors = append(snap.Errors, "disk: "+err.Error())
		return
	}
	if stat.Bsize <= 0 {
		snap.Errors = append(snap.Errors, "disk: filesystem block size is not positive")
		return
	}
	blockSize := uint64(stat.Bsize)
	total := uint64(stat.Blocks) * blockSize
	free := uint64(stat.Bfree) * blockSize
	available := uint64(stat.Bavail) * blockSize
	if free > total {
		snap.Errors = append(snap.Errors, "disk: free blocks exceed total blocks")
		return
	}
	used := total - free
	usable := used + available
	snap.DiskTotalBytes = &total
	snap.DiskAvailableBytes = &available
	snap.DiskUsedBytes = &used
	if usable == 0 {
		snap.Errors = append(snap.Errors, "disk: no usable space reported")
		return
	}
	pct := percent(used, usable)
	snap.DiskUsedPct = &pct
}

func collectProcesses(snap *Snapshot, procDir string) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		snap.Errors = append(snap.Errors, "processes: "+err.Error())
		return
	}
	names := make(map[string]struct{})
	for _, entry := range entries {
		if !entry.IsDir() || !isDigits(entry.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, entry.Name(), "comm"))
		if err != nil {
			continue // process may exit while /proc is scanned
		}
		name := strings.TrimSpace(string(raw))
		if name != "" {
			names[name] = struct{}{}
		}
	}
	if len(names) == 0 {
		return
	}
	list := make([]string, 0, len(names))
	for name := range names {
		list = append(list, name)
	}
	sort.Strings(list)
	snap.Processes = list
}

func collectListeningPorts(snap *Snapshot, procDir string) {
	ports := make(map[int]struct{})
	for _, name := range []string{"tcp", "tcp6"} {
		raw, err := os.ReadFile(filepath.Join(procDir, "net", name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			snap.Errors = append(snap.Errors, "listening_ports: "+err.Error())
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			idx := strings.LastIndex(fields[1], ":")
			if idx < 0 {
				continue
			}
			port, err := strconv.ParseUint(fields[1][idx+1:], 16, 16)
			if err != nil || port == 0 {
				continue
			}
			ports[int(port)] = struct{}{}
		}
	}
	if len(ports) == 0 {
		return
	}
	list := make([]int, 0, len(ports))
	for port := range ports {
		list = append(list, port)
	}
	sort.Ints(list)
	snap.ListeningPorts = list
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func percent(part, total uint64) float64 {
	value := float64(part) / float64(total) * 100
	return math.Round(value*100) / 100
}
