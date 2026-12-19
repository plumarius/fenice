// Command checkdeps compares the dependency pins in this repository with
// upstream and reports the ones that are behind (#479). It only reads; the
// weekly workflow (#480) writes its report into an issue.
//
// A newer upstream release counts only once it is -cooldown days old (7 by
// default, the same as Dependabot), so that a bad release is often pulled
// before it reaches us.
//
// Exit status: 0 when every row is ok or info, 1 when a row is behind or
// stale, 2 when a row is error or a flag is wrong. 2 wins over 1.
//
// Upstream answers are untrusted: only version numbers that match
// versionPattern, and dates, reach the report.
//
// Known limits:
//   - For Buildroot and the Go modules the date of a release is a git
//     commit time, which the upstream author sets. A new tag on an old
//     commit, or a commit with a false date, skips the cooldown. Firecracker
//     (published_at) and the kernel (the server's file time) do not have
//     this hole. The cooldown filters bad releases; it is not a security
//     guarantee.
//   - The Go module proxy lists retracted versions too, so UPDATE-TO can
//     name one.
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	defaultCooldownDays = 7
	maxCooldownDays     = 3650
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now())) }

func run(args []string, stdout, stderr io.Writer, now time.Time) int {
	return runWith(args, stdout, stderr, now, upstreamTransport())
}

// upstreamTransport is http.DefaultTransport without a proxy, so that no
// environment variable (HTTPS_PROXY) decides where the tool connects.
func upstreamTransport() http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return tr
}

// runWith is run with the HTTP transport as a parameter, so that tests can
// send every request to a fake upstream. No flag or environment variable
// changes an upstream host.
func runWith(args []string, stdout, stderr io.Writer, now time.Time, transport http.RoundTripper) int {
	fs := flag.NewFlagSet("checkdeps", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", ".", "root of the fenice repository")
	format := fs.String("format", "text", "output format: text or markdown")
	cooldown := fs.Uint("cooldown", defaultCooldownDays, "days a release must be old before it counts")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "checkdeps: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *format != "text" && *format != "markdown" {
		_, _ = fmt.Fprintf(stderr, "checkdeps: -format must be text or markdown, not %q\n", *format)
		return 2
	}
	if *cooldown > maxCooldownDays {
		_, _ = fmt.Fprintf(stderr, "checkdeps: -cooldown must be at most %d days\n", maxCooldownDays)
		return 2
	}

	c := &checker{
		repo:     *repo,
		fetch:    newFetcher(transport, os.Getenv("GITHUB_TOKEN")),
		now:      now.UTC(),
		cooldown: time.Duration(*cooldown) * 24 * time.Hour,
		stderr:   stderr,
	}
	rows := c.all()
	if *format == "markdown" {
		writeMarkdown(stdout, rows, *cooldown)
	} else {
		writeText(stdout, rows, *cooldown)
	}
	return exitCode(rows)
}

// checker runs every check. Each check returns rows; a failure becomes a
// row with status error, and its details go to stderr only.
type checker struct {
	repo     string
	fetch    *fetcher
	now      time.Time
	cooldown time.Duration
	stderr   io.Writer
}

func (c *checker) all() []row {
	var rows []row
	rows = append(rows, c.firecracker()...)
	rows = append(rows, c.kernel()...)
	rows = append(rows, c.buildroot()...)
	rows = append(rows, c.goTools()...)
	rows = append(rows, c.goVersion(), c.snapshot())
	return rows
}
