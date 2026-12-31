package patchinv

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const dpkgStatusFixture = `Package: nginx
Status: install ok installed
Architecture: amd64
Version: 1.18.0-6

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2

Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.2.13-1

Package: oldpkg
Status: hold ok installed
Architecture: amd64
Version: 1.0~rc1-1

Package: removed
Status: deinstall ok config-files
Architecture: amd64
Version: 9.0
`

const aptPackagesFixture = `Package: nginx
Version: 1.18.0-7
Architecture: amd64

Package: curl
Version: 8.5.0-2
Architecture: amd64

Package: zlib1g
Version: 1:1.2.13-2
Architecture: amd64

Package: oldpkg
Version: 1.0-1
Architecture: amd64

Package: not-installed
Version: 99.0
Architecture: amd64
`

func writeFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFixtureGzip(t *testing.T, root, rel, content string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollectReportsAvailableUpdates(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "var/lib/dpkg/status", dpkgStatusFixture)
	writeFixture(t, root, "var/lib/apt/lists/example_Packages", aptPackagesFixture)
	fixed := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	summary := Collect(root, fixed)
	if summary.Schema != Schema || summary.Status != StatusOK || summary.Manager != ManagerAPT {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if summary.CollectedAt != "2026-12-31T11:00:00Z" {
		t.Fatalf("collected_at = %q", summary.CollectedAt)
	}
	if summary.InstalledPackages != 4 || summary.UpdateCount != 3 || len(summary.UpdatesAvailable) != 3 {
		t.Fatalf("counts installed=%d update_count=%d updates=%v", summary.InstalledPackages, summary.UpdateCount, summary.UpdatesAvailable)
	}
	want := []Update{
		{Package: "nginx", Architecture: "amd64", InstalledVersion: "1.18.0-6", AvailableVersion: "1.18.0-7"},
		{Package: "oldpkg", Architecture: "amd64", InstalledVersion: "1.0~rc1-1", AvailableVersion: "1.0-1"},
		{Package: "zlib1g", Architecture: "amd64", InstalledVersion: "1:1.2.13-1", AvailableVersion: "1:1.2.13-2"},
	}
	if !reflect.DeepEqual(summary.UpdatesAvailable, want) {
		t.Fatalf("updates = %#v, want %#v", summary.UpdatesAvailable, want)
	}
	if len(summary.Errors) != 0 {
		t.Fatalf("errors = %v", summary.Errors)
	}
}

func TestCollectReadsGzipAptListsAndKnownZero(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "var/lib/dpkg/status", dpkgStatusFixture)
	writeFixtureGzip(t, root, "var/lib/apt/lists/example_Packages.gz", aptPackagesFixture)
	summary := Collect(root, time.Time{})
	if summary.Status != StatusOK || summary.UpdateCount != 3 {
		t.Fatalf("gzip list summary: %+v", summary)
	}

	root2 := t.TempDir()
	writeFixture(t, root2, "var/lib/dpkg/status", dpkgStatusFixture)
	writeFixture(t, root2, "var/lib/apt/lists/example_Packages", `Package: curl
Version: 8.5.0-2
Architecture: amd64
`)
	zero := Collect(root2, time.Time{})
	if zero.Status != StatusOK || zero.UpdateCount != 0 || len(zero.UpdatesAvailable) != 0 {
		t.Fatalf("known zero updates: %+v", zero)
	}
	if zero.UpdatesAvailable == nil {
		t.Fatal("updates_available must be an empty array, not null")
	}
}

func TestCollectUnknownNeverFabricatesZero(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "var/lib/dpkg/status", dpkgStatusFixture)
	summary := Collect(root, time.Time{})
	if summary.Status != StatusUnknown || summary.Manager != ManagerUnknown {
		t.Fatalf("missing apt lists must be unknown: %+v", summary)
	}
	if len(summary.Errors) == 0 || summary.UpdateCount != 0 || len(summary.UpdatesAvailable) != 0 {
		t.Fatalf("missing lists errors=%v updates=%v", summary.Errors, summary.UpdatesAvailable)
	}
	empty := Collect(filepath.Join(t.TempDir(), "missing"), time.Time{})
	if empty.Status != StatusUnknown || len(empty.Errors) < 2 || empty.UpdatesAvailable == nil {
		t.Fatalf("missing root: %+v", empty)
	}

	unsupported := t.TempDir()
	writeFixture(t, unsupported, "var/lib/dpkg/status", dpkgStatusFixture)
	writeFixture(t, unsupported, "var/lib/apt/lists/example_Packages.lz4", "not parsed")
	u := Collect(unsupported, time.Time{})
	if u.Status != StatusUnknown || len(u.Errors) == 0 || !strings.Contains(u.Errors[0], "unsupported") {
		t.Fatalf("lz4 list not reported unknown: %+v", u)
	}
}

func TestDebVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.2", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc10", "1.0~rc2", 1},
		{"1.0-1", "1.0-2", -1},
		{"1:1.0", "2.0", 1},
		{"0:1.0", "1.0", 0},
		{"1.0+b1", "1.0", 1},
	}
	for _, tc := range cases {
		if got := debVersionCompare(tc.a, tc.b); got != tc.want {
			t.Errorf("debVersionCompare(%q,%q)=%d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
