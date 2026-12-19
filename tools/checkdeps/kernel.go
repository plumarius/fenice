package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const kernelIndexURL = "https://www.kernel.org/releases.json"

var (
	kernelPinPattern = `(?m)^BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="([^"]+)"`
	// A line of the tarball listing on cdn.kernel.org:
	//   <a href="linux-6.18.67.tar.xz">linux-6.18.67.tar.xz</a>   06-Dec-2026 04:28    148M
	kernelTarball = regexp.MustCompile(`>linux-([0-9]+\.[0-9]+(?:\.[0-9]+)?)\.tar\.xz</a>\s+([0-9]{2}-[A-Za-z]{3}-[0-9]{4} [0-9]{2}:[0-9]{2})`)
)

// kernel checks every distinct kernel pin of the defconfigs against the
// releases on its own branch (6.18.x), and whether kernel.org still
// maintains that branch. Moving to a newer longterm branch is a manual
// decision, so that is only an info row.
func (c *checker) kernel() []row {
	pins, err := c.kernelPins()
	if err != nil || len(pins) == 0 {
		return []row{c.errorRow("linux", "?", "pin not found in the repository", err)}
	}
	maintained, newest, indexErr := c.kernelIndex()

	var rows []row
	for _, pinned := range pins {
		branch := firstNumbers(pinned, 2)
		name := "linux " + branch
		rows = append(rows, c.kernelBranch(name, pinned, branch))
		if indexErr == nil && !maintained[branch] {
			rows = append(rows, row{name: name + " end of life", status: statusBehind, pinned: pinned, target: "-", note: "branch is end of life"})
		}
	}
	if indexErr != nil {
		rows = append(rows, c.errorRow("linux newest longterm", "", "could not read kernel.org", indexErr))
	} else {
		rows = append(rows, row{name: "linux newest longterm", status: statusInfo, note: newest})
	}
	return rows
}

func (c *checker) kernelPins() ([]string, error) {
	files, err := filepath.Glob(filepath.Join(c.repo, "os/configs/*_defconfig"))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if m := regexp.MustCompile(kernelPinPattern).FindSubmatch(data); m != nil {
			seen[string(m[1])] = true
		}
	}
	var pins []string
	for p := range seen {
		pins = append(pins, p)
	}
	sort.Slice(pins, func(i, j int) bool { return compareVersions(pins[i], pins[j]) < 0 })
	return pins, nil
}

func (c *checker) kernelBranch(name, pinned, branch string) row {
	if !validVersion(pinned) {
		return c.errorRow(name, "?", "pin not found in the repository", nil)
	}
	body, err := c.fetch.get("https://cdn.kernel.org/pub/linux/kernel/v" + firstNumbers(pinned, 1) + ".x/")
	if err != nil {
		return c.errorRow(name, pinned, "could not read cdn.kernel.org", err)
	}
	dates := map[string]time.Time{}
	var versions []string
	for _, m := range kernelTarball.FindAllStringSubmatch(string(body), -1) {
		v := m[1]
		if !validVersion(v) || firstNumbers(v, 2) != branch {
			continue
		}
		d, err := time.Parse("02-Jan-2006 15:04", m[2])
		if err != nil {
			continue
		}
		dates[v] = d
		versions = append(versions, v)
	}
	newerVersions, found := newer(pinned, versions)
	if !found {
		return c.errorRow(name, pinned, "pinned version not found upstream", nil)
	}
	var rels []release
	for _, v := range newerVersions {
		rels = append(rels, release{v, dates[v]})
	}
	return c.judge(name, pinned, rels)
}

// kernelIndex reads releases.json: the branches kernel.org maintains, and
// the newest longterm branch. An answer with no longterm entry has changed
// shape, and is an error rather than "every branch is end of life".
func (c *checker) kernelIndex() (maintained map[string]bool, newest string, err error) {
	body, err := c.fetch.get(kernelIndexURL)
	if err != nil {
		return nil, "", err
	}
	var index struct {
		Releases []struct {
			Moniker string `json:"moniker"`
			Version string `json:"version"`
			IsEOL   bool   `json:"iseol"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, "", err
	}
	maintained = map[string]bool{}
	for _, r := range index.Releases {
		if !validVersion(r.Version) {
			continue
		}
		branch := firstNumbers(r.Version, 2)
		if !r.IsEOL {
			maintained[branch] = true
		}
		if r.Moniker == "longterm" && (newest == "" || compareVersions(branch, newest) > 0) {
			newest = branch
		}
	}
	if newest == "" {
		return nil, "", errNoLongterm
	}
	return maintained, newest, nil
}

// firstNumbers returns the first n dotted numbers of a version:
// firstNumbers("6.18.67", 2) is "6.18".
func firstNumbers(v string, n int) string {
	parts := strings.SplitN(v, ".", n+1)
	if len(parts) > n {
		parts = parts[:n]
	}
	return strings.Join(parts, ".")
}
