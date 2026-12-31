// Package patchinv collects a read-only inventory of installed packages and
// available updates from local Debian/Ubuntu metadata files (dpkg status and
// apt Packages lists). It never executes a command, opens a socket or writes a
// file. Missing data is reported as status "unknown", never as a healthy zero.
package patchinv

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	Schema         = "remdeskrmm/patches/v1"
	StatusOK       = "ok"
	StatusUnknown  = "unknown"
	ManagerAPT     = "apt"
	ManagerUnknown = "unknown"
)

// Update describes one package with a newer candidate version.
type Update struct {
	Package          string `json:"package"`
	Architecture     string `json:"architecture"`
	InstalledVersion string `json:"installed_version"`
	AvailableVersion string `json:"available_version"`
}

// Summary is the versioned read-only patch inventory payload.
type Summary struct {
	Schema            string   `json:"schema"`
	CollectedAt       string   `json:"collected_at"`
	Status            string   `json:"status"`
	Manager           string   `json:"manager"`
	InstalledPackages int      `json:"installed_packages"`
	UpdateCount       int      `json:"update_count"`
	UpdatesAvailable  []Update `json:"updates_available"`
	Errors            []string `json:"errors,omitempty"`
}

type installedPackage struct {
	Name    string
	Version string
	Arch    string
}

// Collect reads package metadata under root. It supports dpkg status plus apt
// Packages lists (plain or .gz). RPM/dnf databases and .lz4 lists are not
// parsed by this stdlib-only, no-shell collector and make the result unknown.
func Collect(root string, now time.Time) Summary {
	if root == "" {
		root = "/"
	}
	if now.IsZero() {
		now = time.Now()
	}
	summary := Summary{
		Schema:           Schema,
		CollectedAt:      now.UTC().Format(time.RFC3339Nano),
		Status:           StatusOK,
		Manager:          ManagerUnknown,
		UpdatesAvailable: make([]Update, 0),
		Errors:           make([]string, 0),
	}
	installedPath := filepath.Join(root, "var/lib/dpkg/status")
	installed, err := parseDpkgStatus(installedPath)
	if err != nil {
		summary.Errors = append(summary.Errors, err.Error())
	} else {
		summary.Manager = ManagerAPT
		summary.InstalledPackages = len(installed)
	}
	candidates, listErr := parseAptLists(filepath.Join(root, "var/lib/apt/lists"))
	if listErr != nil {
		summary.Errors = append(summary.Errors, listErr.Error())
	}
	if err == nil && listErr == nil {
		updates := make([]Update, 0)
		for _, pkg := range installed {
			cand, ok := candidates[pkgKey(pkg.Name, pkg.Arch)]
			if !ok {
				continue
			}
			if debVersionCompare(cand, pkg.Version) > 0 {
				updates = append(updates, Update{
					Package:          pkg.Name,
					Architecture:     pkg.Arch,
					InstalledVersion: pkg.Version,
					AvailableVersion: cand,
				})
			}
		}
		sort.Slice(updates, func(i, j int) bool {
			if updates[i].Package == updates[j].Package {
				return updates[i].Architecture < updates[j].Architecture
			}
			return updates[i].Package < updates[j].Package
		})
		summary.UpdatesAvailable = updates
		summary.UpdateCount = len(updates)
	}
	if len(summary.Errors) > 0 {
		summary.Status = StatusUnknown
		summary.Manager = ManagerUnknown
	}
	return summary
}

func pkgKey(name, arch string) string {
	return name + "\x00" + arch
}

func parseDpkgStatus(path string) (map[string]installedPackage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("dpkg status unavailable: %w", err)
	}
	installed := make(map[string]installedPackage)
	fields := map[string]string{}
	flush := func() {
		if len(fields) == 0 {
			return
		}
		name := fields["Package"]
		version := fields["Version"]
		arch := fields["Architecture"]
		status := fields["Status"]
		if name != "" && version != "" && arch != "" && strings.Contains(status, " installed") {
			installed[pkgKey(name, arch)] = installedPackage{Name: name, Version: version, Arch: arch}
		}
		fields = map[string]string{}
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	flush()
	return installed, nil
}

func parseAptLists(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("apt lists unavailable: %w", err)
	}
	candidates := make(map[string]string)
	readable := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.Contains(name, "Packages") {
			continue
		}
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".lz4") || strings.HasSuffix(lower, ".xz") || strings.HasSuffix(lower, ".bz2") {
			return nil, fmt.Errorf("unsupported apt list compression: %s", name)
		}
		path := filepath.Join(dir, name)
		parsed, err := parsePackagesFile(path)
		if err != nil {
			return nil, err
		}
		readable++
		for key, version := range parsed {
			if existing, ok := candidates[key]; !ok || debVersionCompare(version, existing) > 0 {
				candidates[key] = version
			}
		}
	}
	if readable == 0 {
		return nil, fmt.Errorf("no readable apt Packages lists under %s", dir)
	}
	return candidates, nil
}

func parsePackagesFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open apt list: %w", err)
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(file)
		if err != nil {
			return nil, fmt.Errorf("open gzip apt list %s: %w", filepath.Base(path), err)
		}
		defer gz.Close()
		reader = gz
	}
	candidates := make(map[string]string)
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	fields := map[string]string{}
	flush := func() {
		name := fields["Package"]
		version := fields["Version"]
		arch := fields["Architecture"]
		if name != "" && version != "" && arch != "" {
			key := pkgKey(name, arch)
			if existing, ok := candidates[key]; !ok || debVersionCompare(version, existing) > 0 {
				candidates[key] = version
			}
		}
		fields = map[string]string{}
	}
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read apt list %s line %d: %w", filepath.Base(path), lineNo, err)
	}
	flush()
	return candidates, nil
}

// debVersionCompare implements the Debian version ordering (epoch, upstream
// version, revision) with the standard tilde and digit-run rules.
func debVersionCompare(a, b string) int {
	ea, ua, ra := splitDebVersion(a)
	eb, ub, rb := splitDebVersion(b)
	if c := compareNumeric(ea, eb); c != 0 {
		return c
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func splitDebVersion(version string) (string, string, string) {
	epoch := "0"
	rest := version
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		epoch = rest[:idx]
		rest = rest[idx+1:]
	}
	upstream := rest
	revision := ""
	if idx := strings.LastIndexByte(rest, '-'); idx >= 0 {
		upstream = rest[:idx]
		revision = rest[idx+1:]
	}
	return epoch, upstream, revision
}

func compareNumeric(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if a == "" {
		a = "0"
	}
	if b == "" {
		b = "0"
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac := order(a, i)
			bc := order(b, j)
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		firstDiff := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if firstDiff == 0 && a[i] != b[j] {
				if a[i] < b[j] {
					firstDiff = -1
				} else {
					firstDiff = 1
				}
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

func order(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	if c == '~' {
		return -1
	}
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return int(c)
	}
	return int(c) + 256
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
