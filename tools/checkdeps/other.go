package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	goDownloadsURL    = "https://go.dev/dl/?mode=json"
	snapshotMaxAge    = 30 * 24 * time.Hour
	snapshotMaxAgeDay = 30
)

var ciGoVersion = regexp.MustCompile(`(?m)go-version:\s*([0-9][0-9.x]*)\s*$`)

// goVersion is only info: the go line in go.mod is the oldest Go the code
// builds with, and CI follows the newest patch release by itself.
func (c *checker) goVersion() row {
	const name = "go"
	pinned, err := c.goPin()
	if err != nil {
		return c.errorRow(name, "?", "pin not found in the repository", err)
	}
	body, err := c.fetch.get(goDownloadsURL)
	var downloads []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if err == nil {
		err = json.Unmarshal(body, &downloads)
	}
	if err != nil {
		return c.errorRow(name, pinned, "could not read go.dev", err)
	}
	newest := ""
	for _, d := range downloads {
		v := strings.TrimPrefix(d.Version, "go")
		if d.Stable && validVersion(v) && (newest == "" || compareVersions(v, newest) > 0) {
			newest = v
		}
	}
	if newest == "" {
		return c.errorRow(name, pinned, "could not read go.dev", nil)
	}
	return row{name: name, status: statusInfo, pinned: pinned, note: "newest Go " + newest + "; CI uses " + c.ciGoVersions()}
}

func (c *checker) ciGoVersions() string {
	files, _ := filepath.Glob(filepath.Join(c.repo, ".github/workflows/*.yml"))
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range ciGoVersion.FindAllStringSubmatch(string(data), -1) {
			seen[m[1]] = true
		}
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return "none found"
	}
	return strings.Join(out, " ")
}

// snapshot reports the age of the Debian snapshot of the guest image. It
// has no upstream to ask: an old snapshot misses security updates.
func (c *checker) snapshot() row {
	const name = "debian snapshot"
	t, err := c.snapshotPin()
	if err != nil {
		return c.errorRow(name, "?", "pin not found in the repository", err)
	}
	age := c.now.Sub(t)
	status := statusOK
	if age > snapshotMaxAge {
		status = statusStale
	}
	return row{name: name, status: status, pinned: t.Format("2006-01-02"),
		note: fmt.Sprintf("%d days old (limit %d)", days(age), snapshotMaxAgeDay)}
}

func (c *checker) goPin() (string, error) { return c.pin("go.mod", `(?m)^go ([0-9.]+)\s*$`) }

func (c *checker) snapshotPin() (time.Time, error) {
	value, err := c.pin("guest/rootfs/debian/snapshot", `(?m)^SNAPSHOT=(\S+)`)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse("20060102T150405Z", value)
}
