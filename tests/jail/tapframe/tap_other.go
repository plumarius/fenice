//go:build !linux

package main

import "errors"

// tap is Linux only; this file lets the frame builders and their tests
// build on the Mac.
type tap struct{}

var errLinux = errors.New("tapframe runs on Linux only")

func attach(string, int, int) (*tap, error) { return nil, errLinux }

func (*tap) addrs() ([6]byte, [4]byte, error) { return [6]byte{}, [4]byte{}, errLinux }

func (*tap) write([]byte) error { return errLinux }

func (*tap) close() {}
