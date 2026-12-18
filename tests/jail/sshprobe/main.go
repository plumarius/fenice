// Command sshprobe waits for a guest's TCP port 22 to accept a connection
// and reads the SSH banner on that same connection, printing CLOCK_MONOTONIC
// nanosecond timestamps for both events.
//
// Inside a VM's network namespace (ADR 0020), the VM table accepts guest
// replies only to the gateway address and the forward port range, so vm.sh
// passes -local and -ports to bind each attempt there.
//
// Usage:
//
//	sshprobe [-v] [-local IP [-ports FIRST-LAST]] [-within DURATION] HOST:PORT
//
// Output on stdout:
//
//	tcp_ns=<monotonic nanoseconds when TCP connect succeeded>
//	banner_ns=<monotonic nanoseconds when the SSH banner line was read>
//	banner=<trimmed banner line>
//
// With -v, it also prints to stderr each change in why an attempt failed,
// with its CLOCK_MONOTONIC time, for example:
//
//	sshprobe: 1234567890 attempt 1: i/o timeout
//	sshprobe: 2234567890 attempt 10: connection refused
//
// Exit status: 0 on success, 1 on timeout or protocol error, 2 on bad usage.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultWithin      = 60 * time.Second
	dialAttemptTimeout = 100 * time.Millisecond
	retrySleep         = 10 * time.Millisecond
	maxBannerBytes     = 256
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, monoNow))
}

func run(args []string, stdout, stderr io.Writer, now func() int64) int {
	fs := flag.NewFlagSet("sshprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	local := fs.String("local", "", "local IP address to bind")
	ports := fs.String("ports", "", "inclusive source port range FIRST-LAST (requires -local)")
	within := fs.Duration("within", defaultWithin, "maximum total time to wait")
	verbose := fs.Bool("v", false, "print each change in why an attempt failed to stderr")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 1 || *within <= 0 || (*ports != "" && *local == "") {
		usage(stderr)
		return 2
	}

	var localIP net.IP
	if *local != "" {
		localIP = net.ParseIP(*local)
		if localIP == nil {
			say(stderr, "sshprobe: invalid -local IP %q\n", *local)
			return 2
		}
	}
	firstPort, lastPort, err := parsePorts(*ports)
	if err != nil {
		say(stderr, "sshprobe: invalid -ports %q: %v\n", *ports, err)
		return 2
	}

	var trace io.Writer
	if *verbose {
		trace = stderr
	}
	tcpNS, bannerNS, banner, err := probe(rest[0], localIP, firstPort, lastPort, *within, now, trace)
	if err != nil {
		say(stderr, "sshprobe: %v\n", err)
		return 1
	}
	say(stdout, "tcp_ns=%d\nbanner_ns=%d\nbanner=%s\n", tcpNS, bannerNS, banner)
	return 0
}

func usage(w io.Writer) {
	say(w, "usage: sshprobe [-v] [-local IP [-ports FIRST-LAST]] [-within DURATION] HOST:PORT\n")
}

func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

func parsePorts(s string) (int, int, error) {
	if s == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, errors.New("expected FIRST-LAST")
	}
	first, err := strconv.Atoi(a)
	if err != nil || first < 1 || first > 65535 {
		return 0, 0, errors.New("bad first port")
	}
	last, err := strconv.Atoi(b)
	if err != nil || last < first || last > 65535 {
		return 0, 0, errors.New("bad last port")
	}
	return first, last, nil
}

// failure names why an attempt failed without its addresses and ports, so
// that the same reason prints once in -v output however often it repeats.
func failure(err error) string {
	var se *os.SyscallError
	switch {
	case errors.As(err, &se):
		return se.Err.Error()
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded):
		return "i/o timeout"
	default:
		return err.Error()
	}
}

// probe connects until the banner is read; trace, when not nil, gets each
// change in why an attempt failed.
func probe(target string, localIP net.IP, firstPort, lastPort int, within time.Duration, now func() int64, trace io.Writer) (int64, int64, string, error) {
	attempts := 0
	lastWhy := ""
	note := func(err error) {
		if why := failure(err); trace != nil && why != lastWhy {
			say(trace, "sshprobe: %d attempt %d: %s\n", now(), attempts, why)
			lastWhy = why
		}
	}
	deadline := time.Now().Add(within)
	port := firstPort
	addrInUseStreak := 0
	portCount := lastPort - firstPort + 1
	var lastErr error

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			if lastErr == nil {
				lastErr = errors.New("timed out")
			}
			return 0, 0, "", fmt.Errorf("no SSH banner from %s within %s: %w", target, within, lastErr)
		}

		attemptTimeout := min(dialAttemptTimeout, rem)
		var localAddr net.Addr
		if localIP != nil {
			localAddr = &net.TCPAddr{IP: localIP, Port: port}
			if firstPort > 0 {
				port++
				if port > lastPort {
					port = firstPort
				}
			}
		}

		attemptStart := time.Now()
		attempts++
		d := net.Dialer{LocalAddr: localAddr}
		ctx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
		conn, err := d.DialContext(ctx, "tcp", target)
		cancel()
		if err != nil {
			lastErr = err
			note(err)
			if errors.Is(err, syscall.EADDRINUSE) && firstPort > 0 {
				addrInUseStreak++
				if addrInUseStreak < portCount {
					continue
				}
			}
			addrInUseStreak = 0
			sleepLeft(retrySleep-time.Since(attemptStart), deadline)
			continue
		}
		addrInUseStreak = 0

		tcpNS := now()
		_ = conn.SetReadDeadline(deadline)
		line, readErr := bufio.NewReader(io.LimitReader(conn, maxBannerBytes)).ReadString('\n')
		bannerNS := now()
		_ = conn.Close()
		if readErr != nil {
			lastErr = readErr
			note(readErr)
			if time.Now().Before(deadline) {
				sleepLeft(retrySleep, deadline)
				continue
			}
			return 0, 0, "", fmt.Errorf("read banner from %s: %w", target, readErr)
		}
		banner := strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(banner, "SSH-") {
			return 0, 0, "", fmt.Errorf("unexpected banner from %s: %q", target, banner)
		}
		return tcpNS, bannerNS, banner, nil
	}
}

func sleepLeft(d time.Duration, deadline time.Time) {
	if d <= 0 {
		return
	}
	if rem := time.Until(deadline); rem < d {
		d = rem
	}
	if d > 0 {
		time.Sleep(d)
	}
}
