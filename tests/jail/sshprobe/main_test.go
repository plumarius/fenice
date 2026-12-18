package main

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func parseKV(t *testing.T, out string) map[string]string {
	t.Helper()
	m := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("bad output line %q", line)
		}
		m[k] = v
	}
	return m
}

func TestImmediateBanner(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n"))
		_ = c.Close()
	}()

	var out, errOut bytes.Buffer
	code := run([]string{"-within", "2s", l.Addr().String()}, &out, &errOut, monoNow)
	if code != 0 {
		t.Fatalf("exit %d, err %q; want 0", code, errOut.String())
	}
	kv := parseKV(t, out.String())
	tcpNS, err := strconv.ParseInt(kv["tcp_ns"], 10, 64)
	if err != nil || tcpNS <= 0 {
		t.Fatalf("bad tcp_ns %q: %v", kv["tcp_ns"], err)
	}
	bannerNS, err := strconv.ParseInt(kv["banner_ns"], 10, 64)
	if err != nil || bannerNS < tcpNS {
		t.Fatalf("bad banner_ns %q (tcp_ns=%d): %v", kv["banner_ns"], tcpNS, err)
	}
	if kv["banner"] != "SSH-2.0-OpenSSH_10.0p2 Debian-7" {
		t.Errorf("banner = %q, want SSH-2.0-OpenSSH_10.0p2 Debian-7", kv["banner"])
	}
}

func TestDelayedBannerMeasuresSeparateTimestamps(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		time.Sleep(60 * time.Millisecond)
		_, _ = c.Write([]byte("SSH-2.0-Delayed\r\n"))
		_ = c.Close()
	}()

	var out, errOut bytes.Buffer
	code := run([]string{"-within", "2s", l.Addr().String()}, &out, &errOut, monoNow)
	if code != 0 {
		t.Fatalf("exit %d, err %q; want 0", code, errOut.String())
	}
	kv := parseKV(t, out.String())
	tcpNS, _ := strconv.ParseInt(kv["tcp_ns"], 10, 64)
	bannerNS, _ := strconv.ParseInt(kv["banner_ns"], 10, 64)
	if gap := time.Duration(bannerNS - tcpNS); gap < 40*time.Millisecond {
		t.Errorf("banner_ns - tcp_ns = %v, want >= 40ms", gap)
	}
}

func TestRetriesUntilListenerReady(t *testing.T) {
	// Reserve an ephemeral port, close it so dials get ECONNREFUSED, then
	// start listening again shortly after probe begins.
	l0, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l0.Addr().String()
	_ = l0.Close()

	var mu sync.Mutex
	var l net.Listener
	go func() {
		time.Sleep(50 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return
		}
		mu.Lock()
		l = ln
		mu.Unlock()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("SSH-2.0-AfterRetry\r\n"))
		_ = c.Close()
	}()
	t.Cleanup(func() {
		mu.Lock()
		if l != nil {
			_ = l.Close()
		}
		mu.Unlock()
	})

	var out, errOut bytes.Buffer
	code := run([]string{"-within", "2s", addr}, &out, &errOut, monoNow)
	if code != 0 {
		t.Fatalf("exit %d, err %q; want 0", code, errOut.String())
	}
	kv := parseKV(t, out.String())
	if kv["banner"] != "SSH-2.0-AfterRetry" {
		t.Errorf("banner = %q, want SSH-2.0-AfterRetry", kv["banner"])
	}
}

func TestLocalPortRangeBinding(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	peerPort := make(chan int, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		peerPort <- c.RemoteAddr().(*net.TCPAddr).Port
		_, _ = c.Write([]byte("SSH-2.0-Bound\r\n"))
		_ = c.Close()
	}()

	var out, errOut bytes.Buffer
	code := run([]string{"-local", "127.0.0.1", "-ports", "41000-41099", "-within", "2s", l.Addr().String()},
		&out, &errOut, monoNow)
	if code != 0 {
		t.Fatalf("exit %d, err %q; want 0", code, errOut.String())
	}
	p := <-peerPort
	if p < 41000 || p > 41099 {
		t.Errorf("client bound port %d, want in 41000-41099", p)
	}
}

func TestUnexpectedBannerFails(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n"))
		_ = c.Close()
	}()

	var out, errOut bytes.Buffer
	code := run([]string{"-within", "2s", l.Addr().String()}, &out, &errOut, monoNow)
	if code != 1 || !strings.Contains(errOut.String(), "unexpected banner") {
		t.Errorf("exit %d, err %q; want 1 and unexpected banner", code, errOut.String())
	}
}

func TestTimeoutFails(t *testing.T) {
	l0, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l0.Addr().String()
	_ = l0.Close()

	var out, errOut bytes.Buffer
	code := run([]string{"-within", "80ms", addr}, &out, &errOut, monoNow)
	if code != 1 || !strings.Contains(errOut.String(), "no SSH banner") {
		t.Errorf("exit %d, err %q; want 1 and timeout error", code, errOut.String())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"a", "b"},
		{"-ports", "40000-40999", "127.0.0.1:22"},
		{"-local", "not-an-ip", "127.0.0.1:22"},
		{"-local", "127.0.0.1", "-ports", "bad", "127.0.0.1:22"},
		{"-local", "127.0.0.1", "-ports", "500-400", "127.0.0.1:22"},
		{"-within", "-1s", "127.0.0.1:22"},
		{"-unknown", "127.0.0.1:22"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut, monoNow); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
}

// TestVerboseNamesEachFailureOnce: with -v, a closed port prints
// "connection refused" once, however many attempts fail the same way.
func TestVerboseNamesEachFailureOnce(t *testing.T) {
	l0, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l0.Addr().String()
	_ = l0.Close()

	var out, errOut bytes.Buffer
	code := run([]string{"-v", "-within", "100ms", addr}, &out, &errOut, monoNow)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if n := strings.Count(errOut.String(), "connection refused"); n != 2 {
		// One trace line, and one in the final error.
		t.Errorf("connection refused printed %d times, want 2; stderr %q", n, errOut.String())
	}
	if !strings.Contains(errOut.String(), "attempt 1: connection refused") {
		t.Errorf("stderr %q, want the first attempt's reason", errOut.String())
	}
}
