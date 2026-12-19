//go:build !(linux && amd64)

package main

import (
	"io"
	"syscall"
)

// The probe makes x86_64 Linux system calls by number, so it runs on
// linux/amd64 only; this file lets the table, the report and their tests
// build on the Mac too.

const linuxOnly = "the escape probe runs on linux/amd64 only"

func probeMode(_ config, stdout io.Writer) int {
	say(stdout, "escape-probe: setup: %s\n", linuxOnly)
	return exitSetup
}

func tryMode(_, _ string, stderr io.Writer) int {
	say(stderr, "escape-probe: %s\n", linuxOnly)
	return 2
}

func whoamiMode(_ io.Writer) int { return 2 }

func segvMode(_, stderr io.Writer) int {
	say(stderr, "escape-probe: %s\n", linuxOnly)
	return 2
}

func wrapMode(_ string, _ []string, stderr io.Writer) int {
	say(stderr, "escape-probe: %s\n", linuxOnly)
	return 2
}

func writeFD(fd int, b []byte) (int, error) { return syscall.Write(fd, b) }
