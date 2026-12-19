package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

const (
	buildrootTagsURL   = "https://api.github.com/repos/buildroot/buildroot/tags?per_page=100"
	buildrootCommitURL = "https://api.github.com/repos/buildroot/buildroot/commits/"
)

var (
	buildrootTag = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}(\.[0-9]+)?$`)
	gitSHA       = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// buildroot checks point releases in the pinned series (2026.11.x) and
// newer series. A regular series (.05, .08, .11) stops getting fixes when
// the next one is out, so a newer series can be behind. A long-term series
// (.02) gets fixes for a year, so for it a newer series is only info.
func (c *checker) buildroot() []row {
	const seriesName, newerName = "buildroot %s.x", "buildroot newer series"
	pinned, err := c.buildrootPin()
	if err != nil || !buildrootTag.MatchString(pinned) {
		return []row{c.errorRow("buildroot", "?", "pin not found in the repository", err)}
	}
	series := firstNumbers(pinned, 2)
	nameSeries := strings.Replace(seriesName, "%s", series, 1)
	fail := func(note string, err error) []row {
		return []row{c.errorRow(nameSeries, pinned, note, err), c.errorRow(newerName, pinned, note, nil)}
	}

	body, err := c.fetch.get(buildrootTagsURL)
	var tags []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err == nil {
		err = json.Unmarshal(body, &tags)
	}
	if err != nil {
		return fail("could not read api.github.com", err)
	}
	shas := map[string]string{}
	var versions []string
	for _, t := range tags {
		if buildrootTag.MatchString(t.Name) {
			shas[t.Name] = t.Commit.SHA
			versions = append(versions, t.Name)
		}
	}
	newerVersions, found := newer(pinned, versions)
	if !found {
		return fail("pinned version not found upstream", nil)
	}

	// Only the tags newer than the pin need a date: one request each.
	var inSeries, later []release
	for _, v := range newerVersions {
		sha := shas[v]
		if !gitSHA.MatchString(sha) {
			return fail("could not read api.github.com", nil)
		}
		body, err := c.fetch.get(buildrootCommitURL + sha)
		var commit struct {
			Commit struct {
				Committer struct {
					Date string `json:"date"`
				} `json:"committer"`
			} `json:"commit"`
		}
		if err == nil {
			err = json.Unmarshal(body, &commit)
		}
		if err != nil {
			return fail("could not read api.github.com", err)
		}
		d, err := parseTime(commit.Commit.Committer.Date)
		if err != nil {
			return fail("could not read api.github.com", err)
		}
		if firstNumbers(v, 2) == series {
			inSeries = append(inSeries, release{v, d})
		} else {
			later = append(later, release{v, d})
		}
	}
	newerRow := c.judge(newerName, pinned, later)
	if strings.HasSuffix(series, ".02") && newerRow.status == statusBehind {
		newerRow.status = statusInfo
	}
	return []row{c.judge(nameSeries, pinned, inSeries), newerRow}
}

func (c *checker) buildrootPin() (string, error) {
	return c.pin("Makefile", `(?m)^BUILDROOT_VERSION\s*:=\s*(\S+)`)
}
