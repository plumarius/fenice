//go:build !linux

package main

import (
	"errors"
	"io"
	"time"
)

// The raw, packet and netlink sockets are Linux only; this file lets the
// rest of netprobe and its tests build on the Mac.

var errLinux = errors.New("this command runs on Linux only")

func ping([4]byte, time.Duration) (bool, error) { return false, errLinux }

func sendRaw([4]byte, [][]byte) (int, error) { return 0, errLinux }

func greProbe([4]byte, []byte, time.Duration) (string, error) { return "", errLinux }

func sendARP(string, int, [4]byte) error { return errLinux }

func nflog([]uint16, time.Duration, io.Writer) error { return errLinux }
