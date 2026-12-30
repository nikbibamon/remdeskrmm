// Package metrics collects local Linux system metrics. Missing or unreadable
// metrics stay nil and are listed in Errors; they are never replaced with zero.
package metrics

import (
	"fmt"
	"math"
	"path/filepath"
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

func percent(part, total uint64) float64 {
	value := float64(part) / float64(total) * 100
	return math.Round(value*100) / 100
}
