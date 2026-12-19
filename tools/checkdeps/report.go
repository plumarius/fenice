package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	statusOK     = "ok"
	statusBehind = "behind"
	statusStale  = "stale"
	statusInfo   = "info"
	statusError  = "error"
)

// row is one line of the report. Every field is text the tool writes
// itself, a version that passed validVersion, or a date.
type row struct {
	name, status, pinned, target, note string
}

type release struct {
	version string
	date    time.Time
}

// errorRow reports a check that could not be done. note is a fixed text;
// err, which may hold a URL, goes to stderr only.
func (c *checker) errorRow(name, pinned, note string, err error) row {
	if err != nil {
		_, _ = fmt.Fprintf(c.stderr, "checkdeps: %s: %v\n", name, err)
	}
	return row{name: name, status: statusError, pinned: pinned, target: "?", note: note}
}

// newer returns the versions in all that are newer than pinned, and
// whether pinned itself is in all. A pin missing from the upstream answer
// means the answer changed shape or the pin fell off it.
func newer(pinned string, all []string) (out []string, found bool) {
	for _, v := range all {
		switch c := compareVersions(v, pinned); {
		case v == pinned:
			found = true
		case c > 0:
			out = append(out, v)
		}
	}
	return out, found
}

// judge decides a row from the releases newer than the pin. The target is
// the newest release past the cooldown; newer ones still in the cooldown
// go in the note.
func (c *checker) judge(name, pinned string, rels []release) row {
	r := row{name: name, status: statusOK, pinned: pinned, target: pinned}
	sort.Slice(rels, func(i, j int) bool { return compareVersions(rels[i].version, rels[j].version) < 0 })
	var young []string
	for _, rel := range rels {
		age := c.now.Sub(rel.date)
		if age >= c.cooldown {
			r.status, r.target = statusBehind, rel.version
			r.note = "released " + rel.date.UTC().Format("2006-01-02")
		} else {
			young = append(young, fmt.Sprintf("%s (%dd)", rel.version, days(age)))
		}
	}
	if len(young) > 0 {
		r.note = joinNote(r.note, "in cooldown: "+strings.Join(young, " "))
	}
	return r
}

// days rounds a duration down to whole days; a date in the future is 0.
func days(d time.Duration) int {
	if d < 0 {
		return 0
	}
	return int(d / (24 * time.Hour))
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// pin reads the first submatch of pattern from a file in the repository.
func (c *checker) pin(path, pattern string) (string, error) {
	data, err := os.ReadFile(filepath.Join(c.repo, path))
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(pattern).FindSubmatch(data)
	if m == nil {
		return "", fmt.Errorf("%s: no line matches %s", path, pattern)
	}
	return string(m[1]), nil
}

func exitCode(rows []row) int {
	code := 0
	for _, r := range rows {
		switch r.status {
		case statusError:
			return 2
		case statusBehind, statusStale:
			code = 1
		}
	}
	return code
}

func cooldownLine(days uint) string {
	if days == defaultCooldownDays {
		return ""
	}
	return fmt.Sprintf("Cooldown: %d days (not the default %d).", days, defaultCooldownDays)
}

func writeText(w io.Writer, rows []row, cooldown uint) {
	if line := cooldownLine(cooldown); line != "" {
		_, _ = fmt.Fprintln(w, line)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "DEPENDENCY\tSTATUS\tPINNED\tUPDATE-TO\tNOTE")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.name, r.status, r.pinned, r.target, r.note)
	}
	_ = tw.Flush()
}

func writeMarkdown(w io.Writer, rows []row, cooldown uint) {
	if line := cooldownLine(cooldown); line != "" {
		_, _ = fmt.Fprintf(w, "%s\n\n", line)
	}
	_, _ = fmt.Fprintln(w, "| DEPENDENCY | STATUS | PINNED | UPDATE-TO | NOTE |")
	_, _ = fmt.Fprintln(w, "| --- | --- | --- | --- | --- |")
	for _, r := range rows {
		_, _ = fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", r.name, r.status, r.pinned, r.target, r.note)
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", marker(rows))
}

// marker is the last line of the Markdown report. The weekly workflow
// compares it as a plain string to decide whether to comment.
func marker(rows []row) string {
	var items []string
	for _, r := range rows {
		name := strings.ReplaceAll(r.name, " ", "-")
		switch r.status {
		case statusBehind:
			items = append(items, name+"="+r.target)
		case statusStale:
			items = append(items, name+"="+r.pinned)
		}
	}
	sort.Strings(items)
	if len(items) == 0 {
		return "<!-- checkdeps-behind: -->"
	}
	return "<!-- checkdeps-behind: " + strings.Join(items, " ") + " -->"
}

func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }

var errNoLongterm = errors.New("releases.json has no longterm entry")
