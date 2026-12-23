// Command fcapi sends requests to Firecracker's API on its Unix socket.
// The debug build has BusyBox only, which has no HTTP client for a Unix
// socket, so tests/jail/vm.sh and host-test.sh use this instead.
// tests/jail/stage builds it for linux/amd64 and puts it on the staging disk.
// It is test code: nothing of tests/jail is in a Host image.
//
// Usage:
//
//	fcapi SOCKET METHOD PATH [JSON]
//	fcapi -wait-exit PID -within DURATION SOCKET METHOD PATH [JSON]
//	fcapi -boot CONFIG [-within DURATION] [-exit-file PATH] SOCKET
//	fcapi -now
//
// With a single request, it prints the HTTP status line and the body. With
// -wait-exit, after a 2xx answer it checks every 10 ms whether Firecracker's
// process PID is gone, and prints "exited after N ms", counted from just
// before the request.
//
// With -boot, it waits for SOCKET to accept connections (stopping early if
// -exit-file appears), configures the microVM from CONFIG via the API, sends
// InstanceStart, and prints "instance_start_ns=N" on the kernel's
// CLOCK_MONOTONIC clock. With -now, it prints the current CLOCK_MONOTONIC
// timestamp in nanoseconds.
//
// Exit status: 0 on success, 1 on request/boot/wait failure, 2 on bad usage.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// How long a single request may take, how often -wait-exit looks at the
// process, and how often -boot polls for the API socket.
const (
	requestTimeout = 10 * time.Second
	pollEvery      = 10 * time.Millisecond
	bootPollEvery  = time.Millisecond
	defaultBootMax = 5 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, running, monoNow))
}

// run is main without the process: alive reports whether the process with
// a pid is still Firecracker, and now returns monotonic nanoseconds, so the
// tests can fake both.
func run(args []string, stdout, stderr io.Writer, alive func(pid int) bool, now func() int64) int {
	fs := flag.NewFlagSet("fcapi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pid := fs.Int("wait-exit", 0, "after a 2xx answer, wait for this Firecracker pid to exit")
	within := fs.Duration("within", 0, "with -wait-exit or -boot: maximum time to wait")
	bootCfg := fs.String("boot", "", "configure and InstanceStart a microVM from this JSON config file")
	exitFile := fs.String("exit-file", "", "with -boot: stop waiting for SOCKET if this file appears")
	printNow := fs.Bool("now", false, "print CLOCK_MONOTONIC nanoseconds and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()

	if *printNow {
		if *pid != 0 || *within != 0 || *bootCfg != "" || *exitFile != "" || len(rest) != 0 {
			usage(stderr)
			return 2
		}
		say(stdout, "%d\n", now())
		return 0
	}

	if *bootCfg != "" {
		if *pid != 0 || *within < 0 || len(rest) != 1 {
			usage(stderr)
			return 2
		}
		maxWait := *within
		if maxWait == 0 {
			maxWait = defaultBootMax
		}
		return runBoot(*bootCfg, rest[0], maxWait, *exitFile, stdout, stderr, now)
	}

	if *exitFile != "" || len(rest) < 3 || len(rest) > 4 || (*pid != 0) != (*within > 0) || *pid < 0 {
		usage(stderr)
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
	client := newUnixClient(rest[0])
	start := time.Now()
	status, answer, err := request(client, rest[1], rest[2], body)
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

func usage(w io.Writer) {
	say(w, "usage: fcapi [-wait-exit PID -within DURATION] SOCKET METHOD PATH [JSON]\n")
	say(w, "       fcapi -boot CONFIG [-within DURATION] [-exit-file PATH] SOCKET\n")
	say(w, "       fcapi -now\n")
}

// vmConfig is the subset of Firecracker's config JSON that vm.sh writes,
// plus "serial", the body of PUT /serial. Firecracker does not read that key
// from a config file (v1.18.0 src/vmm/src/resources.rs, serial_config is
// serde(skip)), so only the API can set the console's rate limiter (#163).
type vmConfig struct {
	BootSource        json.RawMessage   `json:"boot-source"`
	Drives            []json.RawMessage `json:"drives"`
	NetworkInterfaces []json.RawMessage `json:"network-interfaces"`
	MachineConfig     json.RawMessage   `json:"machine-config"`
	Serial            json.RawMessage   `json:"serial"`
}

type apiStep struct {
	path string
	body string
}

// parseBootConfig turns Firecracker's config JSON into the sequence of API
// PUTs ending with InstanceStart.
func parseBootConfig(data []byte) ([]apiStep, error) {
	var cfg vmConfig
	// A key that fcapi does not turn into a PUT would be dropped without a
	// word, and the VM would boot without that device: refuse it.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("parse config: data after the JSON object")
	}
	if len(cfg.BootSource) == 0 {
		return nil, errors.New("config has no boot-source")
	}
	if len(cfg.MachineConfig) == 0 {
		return nil, errors.New("config has no machine-config")
	}
	var steps []apiStep
	steps = append(steps, apiStep{path: "/boot-source", body: string(cfg.BootSource)})
	for i, raw := range cfg.Drives {
		var meta struct {
			ID string `json:"drive_id"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil || meta.ID == "" {
			return nil, fmt.Errorf("drives[%d]: missing drive_id", i)
		}
		steps = append(steps, apiStep{path: "/drives/" + meta.ID, body: string(raw)})
	}
	for i, raw := range cfg.NetworkInterfaces {
		var meta struct {
			ID string `json:"iface_id"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil || meta.ID == "" {
			return nil, fmt.Errorf("network-interfaces[%d]: missing iface_id", i)
		}
		steps = append(steps, apiStep{path: "/network-interfaces/" + meta.ID, body: string(raw)})
	}
	steps = append(steps, apiStep{path: "/machine-config", body: string(cfg.MachineConfig)})
	if len(cfg.Serial) != 0 {
		steps = append(steps, apiStep{path: "/serial", body: string(cfg.Serial)})
	}
	steps = append(steps, apiStep{path: "/actions", body: `{"action_type":"InstanceStart"}`})
	return steps, nil
}

// runBoot reads cfgPath, waits for socket to accept the first PUT (stopping
// early if exitFile appears), sends the remaining configuration PUTs and
// InstanceStart, and prints the CLOCK_MONOTONIC timestamp taken right when
// InstanceStart returns.
func runBoot(cfgPath, socket string, within time.Duration, exitFile string, stdout, stderr io.Writer, now func() int64) int {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		say(stderr, "fcapi: %v\n", err)
		return 1
	}
	steps, err := parseBootConfig(data)
	if err != nil {
		say(stderr, "fcapi: %v\n", err)
		return 1
	}
	client := newUnixClient(socket)
	status, answer, err := putFirstWithWait(client, steps[0], within, exitFile)
	if err != nil {
		say(stderr, "fcapi: PUT %s: %v\n", steps[0].path, err)
		return 1
	}
	if !is2xx(status) {
		printBadStatus(stderr, steps[0].path, status, answer)
		return 1
	}
	for _, s := range steps[1:] {
		status, answer, err := request(client, http.MethodPut, s.path, s.body)
		if err != nil {
			say(stderr, "fcapi: PUT %s: %v\n", s.path, err)
			return 1
		}
		if !is2xx(status) {
			printBadStatus(stderr, s.path, status, answer)
			return 1
		}
	}
	say(stdout, "instance_start_ns=%d\n", now())
	return 0
}

func printBadStatus(w io.Writer, path, status string, answer []byte) {
	msg := strings.TrimSpace(string(answer))
	if msg != "" {
		say(w, "fcapi: PUT %s: %s: %s\n", path, status, msg)
		return
	}
	say(w, "fcapi: PUT %s: %s\n", path, status)
}

// putFirstWithWait sends the first configuration PUT, retrying every
// bootPollEvery while Firecracker has not yet created or bound its socket,
// until within passes or exitFile appears.
func putFirstWithWait(client *http.Client, step apiStep, within time.Duration, exitFile string) (string, []byte, error) {
	deadline := time.Now().Add(within)
	for {
		if exitFile != "" {
			if _, err := os.Stat(exitFile); err == nil {
				return "", nil, errors.New("firecracker exited before the API socket was ready")
			}
		}
		status, answer, err := request(client, http.MethodPut, step.path, step.body)
		if err == nil {
			return status, answer, nil
		}
		if time.Now().After(deadline) {
			return "", nil, fmt.Errorf("socket not ready within %s: %w", within, err)
		}
		time.Sleep(bootPollEvery)
	}
}

// say prints to the terminal; there is nothing to do when that fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

func newUnixClient(socket string) *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}
}

// request sends one request over client and returns the status line, such as
// "HTTP/1.1 204 No Content", and the body.
func request(client *http.Client, method, path, body string) (string, []byte, error) {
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
