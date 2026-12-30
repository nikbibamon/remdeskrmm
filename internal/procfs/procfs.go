// Package procfs parses the small subset of Linux /proc files used by
// remdeskrmm. Values are returned as-is; callers decide whether a missing
// metric is unknown or an error.
package procfs

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

// ReadLoadavg reads the three load averages from /proc/loadavg.
func ReadLoadavg(path string) (load1, load5, load15 float64, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("loadavg has %d fields, want at least 3", len(fields))
	}
	vals := make([]float64, 3)
	for i := range 3 {
		vals[i], err = strconv.ParseFloat(fields[i], 64)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("loadavg field %d: %w", i+1, err)
		}
		if math.IsNaN(vals[i]) || math.IsInf(vals[i], 0) || vals[i] < 0 {
			return 0, 0, 0, fmt.Errorf("loadavg field %d is not a finite non-negative number", i+1)
		}
	}
	return vals[0], vals[1], vals[2], nil
}

// ReadUptime reads the uptime in seconds from /proc/uptime.
func ReadUptime(path string) (float64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, fmt.Errorf("uptime is empty")
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("uptime field: %w", err)
	}
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0 {
		return 0, fmt.Errorf("uptime field is not a finite non-negative number")
	}
	return seconds, nil
}

// ReadMeminfo parses /proc/meminfo into byte values. Keys with a "kB" unit are
// multiplied by 1024; unitless counters stay as raw numbers.
func ReadMeminfo(path string) (map[string]uint64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	values := make(map[string]uint64)
	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("meminfo line %d: want key and value", lineNo)
		}
		key := strings.TrimSuffix(fields[0], ":")
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("meminfo line %d: %w", lineNo, err)
		}
		hasUnit := len(fields) >= 3
		if hasUnit && fields[2] != "kB" {
			return nil, fmt.Errorf("meminfo line %d: unsupported unit %q", lineNo, fields[2])
		}
		if (key == "MemTotal" || key == "MemAvailable") && !hasUnit {
			return nil, fmt.Errorf("meminfo line %d: %s requires kB unit", lineNo, key)
		}
		if hasUnit {
			if value > math.MaxUint64/1024 {
				return nil, fmt.Errorf("meminfo line %d: %s overflows bytes", lineNo, key)
			}
			value *= 1024
		}
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return values, nil
}
