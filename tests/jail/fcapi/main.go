// Command fcapi sends one request to Firecracker's API on its Unix socket.
// The debug build has BusyBox only, which has no HTTP client for a Unix
// socket, so tests/jail/host-test.sh uses this instead. tests/jail/stage
// builds it for linux/amd64 and puts it on the staging disk. It is test
// code: nothing of tests/jail is in a Host image.
//
// Usage:
//
//	fcapi SOCKET METHOD PATH [JSON]
//	fcapi -wait-exit PID -within DURATION SOCKET METHOD PATH [JSON]
//
// It prints the HTTP status line and the body. With -wait-exit, after a 2xx
// answer it checks every 10 ms whether Firecracker's process PID is gone,
// and prints "exited after N ms", counted from just before the request.
// For example, to stop a VM with Ctrl-Alt-Del within 5 seconds:
//
//	fcapi -wait-exit 394 -within 5s /run/fenice/jail/firecracker/vm-1/root/run/firecracker.socket \
//	  PUT /actions '{"action_type":"SendCtrlAltDel"}'
//
// Exit status: 0 on a 2xx answer (and, with -wait-exit, when the process
// was gone within DURATION), 1 otherwise, 2 on bad usage.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// How long the request itself may take, and how often -wait-exit looks at
// the process.
const (
	requestTimeout = 10 * time.Second
	pollEvery      = 10 * time.Millisecond
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, running))
}

// run is main without the process: alive reports whether the process with
// a pid is still Firecracker, so the tests can fake it.
func run(args []string, stdout, stderr io.Writer, alive func(pid int) bool) int {
	fs := flag.NewFlagSet("fcapi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pid := fs.Int("wait-exit", 0, "after a 2xx answer, wait for this Firecracker pid to exit")
	within := fs.Duration("within", 0, "with -wait-exit: the most time the request and the exit may take")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 3 || len(rest) > 4 || (*pid != 0) != (*within > 0) || *pid < 0 {
		say(stderr, "usage: fcapi [-wait-exit PID -within DURATION] SOCKET METHOD PATH [JSON]\n")
		return 2
	}
	body := ""
	if len(rest) == 4 {
		body = rest[3]
	}

	// A pid that is not Firecracker now would look "exited" at once.
	if *pid != 0 && !alive(*pid) {
		say(stderr, "fcapi: pid %d is not a running firecracker\n", *pid)
		return 1
	}
	start := time.Now()
	status, answer, err := request(rest[0], rest[1], rest[2], body)
	if err != nil {
		say(stderr, "fcapi: %v\n", err)
		return 1
	}
	say(stdout, "%s\n", status)
	if len(answer) > 0 {
		say(stdout, "%s\n", strings.TrimRight(string(answer), "\n"))
	}
	if !is2xx(status) {
		return 1
	}
	if *pid == 0 {
		return 0
	}
	took, gone := waitExit(func() bool { return alive(*pid) }, start, *within)
	if !gone {
		say(stdout, "still running after %d ms\n", took.Milliseconds())
		return 1
	}
	say(stdout, "exited after %d ms\n", took.Milliseconds())
	return 0
}

// say prints to the terminal; there is nothing to do when that fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

// request sends one request over the Unix socket and returns the status
// line, such as "HTTP/1.1 204 No Content", and the body.
func request(socket, method, path, body string) (string, []byte, error) {
	client := &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}
	req, err := http.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = resp.Body.Close() }() // only read
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, err
	}
	return resp.Proto + " " + resp.Status, answer, nil
}

// is2xx reports whether a status line, such as "HTTP/1.1 204 No Content",
// has a 2xx code.
func is2xx(status string) bool {
	f := strings.Fields(status)
	if len(f) < 2 {
		return false
	}
	code, err := strconv.Atoi(f[1])
	return err == nil && code >= 200 && code <= 299
}

// waitExit calls alive every pollEvery until it says false, or until
// within has passed since start. It returns the time since start and
// whether the process was gone in time.
func waitExit(alive func() bool, start time.Time, within time.Duration) (time.Duration, bool) {
	for {
		took := time.Since(start)
		if took > within {
			return took, false
		}
		if !alive() {
			return took, true
		}
		time.Sleep(pollEvery)
	}
}

// running reports whether pid is still a Firecracker process. A pid can be
// reused only after its parent reaps it; vm.sh's supervisor reaps
// Firecracker at once, so the pid could belong to another process soon
// after the exit. The name in /proc/PID/comm tells them apart.
func running(pid int) bool {
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	return err == nil && strings.TrimSpace(string(comm)) == "firecracker"
}
