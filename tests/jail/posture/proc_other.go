//go:build !linux

package main

import "io"

// posture reads /proc and loads seccomp filters, so it runs on Linux only;
// this file lets the rules and their tests build on the Mac.

const linuxOnly = "posture runs on Linux only"

func checkRoot(r *report, _ int, _ string) bool {
	r.fail(linuxOnly)
	return false
}

func checkFDs(r *report, _ int, _ string) { r.fail(linuxOnly) }

func printCookies(r *report, _ int) { r.info(linuxOnly) }

func checkSeccomp(r *report, _, _ int, _ string) { r.fail(linuxOnly) }

func try(_, _ int, _ string, _ call, _, stderr io.Writer) int {
	say(stderr, "%s\n", linuxOnly)
	return 1
}
