package main

import (
	"encoding/json"
	"strings"
)

const firecrackerReleasesURL = "https://api.github.com/repos/firecracker-microvm/firecracker/releases?per_page=100"

// firecracker checks the Firecracker release (with its jailer). Any newer
// release counts, also a new minor one: only the newest two minor
// releases get security fixes.
func (c *checker) firecracker() []row {
	const name = "firecracker"
	pinned, err := c.firecrackerPin()
	if err != nil || !validVersion(pinned) {
		return []row{c.errorRow(name, "?", "pin not found in the repository", err)}
	}
	body, err := c.fetch.get(firecrackerReleasesURL)
	var releases []struct {
		Tag        string `json:"tag_name"`
		Published  string `json:"published_at"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err == nil {
		err = json.Unmarshal(body, &releases)
	}
	if err != nil {
		return []row{c.errorRow(name, pinned, "could not read api.github.com", err)}
	}
	dates := map[string]string{}
	var versions []string
	for _, r := range releases {
		v := strings.TrimPrefix(r.Tag, "v")
		if r.Draft || r.Prerelease || !validVersion(v) {
			continue
		}
		dates[v] = r.Published
		versions = append(versions, v)
	}
	newerVersions, found := newer(pinned, versions)
	if !found {
		return []row{c.errorRow(name, pinned, "pinned version not found upstream", nil)}
	}
	var rels []release
	for _, v := range newerVersions {
		d, err := parseTime(dates[v])
		if err != nil {
			return []row{c.errorRow(name, pinned, "could not read api.github.com", err)}
		}
		rels = append(rels, release{v, d})
	}
	return []row{c.judge(name, pinned, rels)}
}

func (c *checker) firecrackerPin() (string, error) {
	return c.pin("os/package/firecracker/firecracker.mk", `(?m)^FIRECRACKER_VERSION\s*=\s*(\S+)`)
}
