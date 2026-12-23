package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// serve starts a fake Firecracker API on a Unix socket. It answers every
// request with code and answer, and saves the last request's method, path
// and body in got.
func serve(t *testing.T, code int, answer string, got *string) string {
	t.Helper()
	// t.TempDir() can be longer than the 104 bytes a socket path may have
	// on macOS.
	dir, err := os.MkdirTemp("", "fcapi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = r.Method + " " + r.URL.Path + " " + string(b)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, answer)
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

const ctrlAltDel = `{"action_type":"SendCtrlAltDel"}`

const sampleBootCfg = `{
  "boot-source": {"kernel_image_path": "/vmlinux", "boot_args": "console=ttyS0"},
  "drives": [{"drive_id": "rootfs", "path_on_host": "/rootfs.ext4", "is_root_device": true, "is_read_only": false}],
  "network-interfaces": [{"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "06:00:0a:7a:01:02"}],
  "machine-config": {"vcpu_count": 1, "mem_size_mib": 512},
  "serial": {"rate_limiter": {"size": 49152, "refill_time": 12000}}
}`

func TestRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		answer string
		want   int
		out    []string
	}{
		{"204", http.StatusNoContent, "", 0, []string{"HTTP/1.1 204 No Content"}},
		{"200 with a body", http.StatusOK, `{"state":"Running"}`, 0, []string{"HTTP/1.1 200 OK", `{"state":"Running"}`}},
		{"400 with Firecracker's error", http.StatusBadRequest,
			`{"fault_message":"The requested operation is not supported before starting the microVM."}`,
			1, []string{"HTTP/1.1 400 Bad Request", "not supported before starting"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			sock := serve(t, tc.code, tc.answer, &got)
			var out, errOut bytes.Buffer
			never := func(int) bool { t.Error("alive called without -wait-exit"); return false }
			code := run([]string{sock, "PUT", "/actions", ctrlAltDel}, &out, &errOut, never, monoNow)
			if code != tc.want {
				t.Errorf("exit %d, want %d; output %q %q", code, tc.want, out.String(), errOut.String())
			}
			if want := "PUT /actions " + ctrlAltDel; got != want {
				t.Errorf("the server got %q, want %q", got, want)
			}
			for _, s := range tc.out {
				if !strings.Contains(out.String(), s) {
					t.Errorf("output %q does not have %q", out.String(), s)
				}
			}
		})
	}
}

func TestNoServer(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{filepath.Join(t.TempDir(), "none"), "GET", "/"}, &out, &errOut, running, monoNow)
	if code != 1 || !strings.Contains(errOut.String(), "fcapi:") {
		t.Errorf("exit %d, stderr %q; want 1 and an error", code, errOut.String())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"sock", "GET"},
		{"sock", "PUT", "/actions", "{}", "extra"},
		{"-wait-exit", "5", "sock", "PUT", "/actions"},
		{"-within", "5s", "sock", "PUT", "/actions"},
		{"-wait-exit", "-1", "-within", "5s", "sock", "PUT", "/actions"},
		{"-bad", "sock", "GET", "/"},
		{"-now", "extra"},
		{"-now", "-boot", "cfg"},
		{"-boot", "cfg"},
		{"-boot", "cfg", "-wait-exit", "5", "sock"},
		{"-boot", "cfg", "-within", "-1s", "sock"},
		{"-exit-file", "x", "sock", "GET", "/"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut, running, monoNow); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
}

func TestNow(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"-now"}, &out, &errOut, running, func() int64 { return 123456789 })
	if code != 0 || strings.TrimSpace(out.String()) != "123456789" {
		t.Errorf("exit %d, out %q, err %q; want 0 and 123456789", code, out.String(), errOut.String())
	}
	out.Reset()
	code = run([]string{"-now"}, &out, &errOut, running, monoNow)
	n, err := strconv.ParseInt(strings.TrimSpace(out.String()), 10, 64)
	if code != 0 || err != nil || n <= 0 {
		t.Errorf("real monoNow: exit %d, out %q, err %v; want positive int", code, out.String(), err)
	}
}

func TestBootSequence(t *testing.T) {
	dir, err := os.MkdirTemp("", "fcboot")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	cfg := filepath.Join(dir, "vm.json")
	if err := os.WriteFile(cfg, []byte(sampleBootCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var calls []string
	var srv *http.Server
	// Start listening slightly after runBoot begins, to exercise socket wait.
	go func() {
		time.Sleep(30 * time.Millisecond)
		l, err := net.Listen("unix", sock)
		if err != nil {
			return
		}
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			calls = append(calls, r.Method+" "+r.URL.Path+" "+string(b))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		})}
		mu.Lock()
		srv = s
		mu.Unlock()
		_ = s.Serve(l)
	}()
	t.Cleanup(func() {
		mu.Lock()
		s := srv
		mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
	})

	var out, errOut bytes.Buffer
	code := run([]string{"-boot", cfg, "-within", "2s", sock}, &out, &errOut, running, func() int64 { return 987654321 })
	if code != 0 {
		t.Fatalf("exit %d, out %q, err %q; want 0", code, out.String(), errOut.String())
	}
	if strings.TrimSpace(out.String()) != "instance_start_ns=987654321" {
		t.Errorf("out %q, want instance_start_ns=987654321", out.String())
	}
	wantPaths := []string{
		"PUT /boot-source",
		"PUT /drives/rootfs",
		"PUT /network-interfaces/eth0",
		"PUT /machine-config",
		`PUT /serial {"rate_limiter": {"size": 49152, "refill_time": 12000}}`,
		`PUT /actions {"action_type":"InstanceStart"}`,
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != len(wantPaths) {
		t.Fatalf("got %d calls %v, want %d", len(calls), calls, len(wantPaths))
	}
	for i, w := range wantPaths {
		if !strings.HasPrefix(calls[i], w) {
			t.Errorf("call[%d] = %q, want prefix %q", i, calls[i], w)
		}
	}
}

func TestBootStopsOnExitFile(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "vm.json")
	if err := os.WriteFile(cfg, []byte(sampleBootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	exitFile := filepath.Join(dir, "vm.exit")
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = os.WriteFile(exitFile, []byte("148\n"), 0o600)
	}()
	start := time.Now()
	var out, errOut bytes.Buffer
	code := run([]string{"-boot", cfg, "-within", "5s", "-exit-file", exitFile, filepath.Join(dir, "missing.sock")},
		&out, &errOut, running, monoNow)
	if code != 1 || !strings.Contains(errOut.String(), "firecracker exited") {
		t.Errorf("exit %d, stderr %q; want 1 and exit message", code, errOut.String())
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v, should have stopped as soon as exitFile appeared", time.Since(start))
	}
}

func TestBootFailsOnAPIError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "vm.json")
	if err := os.WriteFile(cfg, []byte(sampleBootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var got string
	sock := serve(t, http.StatusBadRequest, `{"fault_message":"bad drive"}`, &got)
	var out, errOut bytes.Buffer
	code := run([]string{"-boot", cfg, "-within", "1s", sock}, &out, &errOut, running, monoNow)
	if code != 1 || !strings.Contains(errOut.String(), "bad drive") || out.Len() != 0 {
		t.Errorf("exit %d, out %q, err %q; want 1 with fault message and no stdout", code, out.String(), errOut.String())
	}
}

func TestBootTimeout(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "vm.json")
	if err := os.WriteFile(cfg, []byte(sampleBootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"-boot", cfg, "-within", "50ms", filepath.Join(dir, "none.sock")},
		&out, &errOut, running, monoNow)
	if code != 1 || !strings.Contains(errOut.String(), "socket not ready") {
		t.Errorf("exit %d, err %q; want 1 and timeout", code, errOut.String())
	}
}

func TestParseBootConfigErrors(t *testing.T) {
	for _, raw := range []string{
		`not json`,
		`{"machine-config":{}}`,
		`{"boot-source":{}}`,
		`{"boot-source":{},"machine-config":{},"drives":[{}]}`,
		`{"boot-source":{},"machine-config":{},"network-interfaces":[{}]}`,
		`{"boot-source":{},"machine-config":{},"entropy":{}}`,
		`{"boot-source":{},"machine-config":{}} {}`,
	} {
		if _, err := parseBootConfig([]byte(raw)); err == nil {
			t.Errorf("parseBootConfig(%q) succeeded, want error", raw)
		}
	}
	steps, err := parseBootConfig([]byte(sampleBootCfg))
	if err != nil {
		t.Fatalf("parseBootConfig(sample): %v", err)
	}
	var paths []string
	for _, s := range steps {
		paths = append(paths, s.path)
	}
	want := []string{"/boot-source", "/drives/rootfs", "/network-interfaces/eth0", "/machine-config", "/serial", "/actions"}
	if !slices.Equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
	steps, err = parseBootConfig([]byte(`{"boot-source":{},"machine-config":{}}`))
	if err != nil {
		t.Fatalf("parseBootConfig(no serial): %v", err)
	}
	for _, s := range steps {
		if s.path == "/serial" {
			t.Error("a config without serial gives a PUT /serial")
		}
	}
}

// waitRun runs fcapi with -wait-exit against a fake server, and fails the
// test when run does not return within limit: a wait without its time
// limit never returns for a process that does not exit.
func waitRun(t *testing.T, code int, within string, alive func(int) bool, limit time.Duration) (int, string) {
	t.Helper()
	var got string
	sock := serve(t, code, "", &got)
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"-wait-exit", "4242", "-within", within, sock, "PUT", "/actions", ctrlAltDel},
			&out, &errOut, alive, monoNow)
	}()
	select {
	case c := <-done:
		return c, out.String() + errOut.String()
	case <-time.After(limit):
		t.Fatalf("run did not return within %v", limit)
		return 0, ""
	}
}

// gone returns an alive func that says the process 4242 runs until after
// has passed since the call to gone.
func gone(t *testing.T, after time.Duration) func(int) bool {
	start := time.Now()
	return func(pid int) bool {
		if pid != 4242 {
			t.Errorf("alive got pid %d, want 4242", pid)
		}
		return time.Since(start) < after
	}
}

func TestWaitExitInTime(t *testing.T) {
	code, out := waitRun(t, http.StatusNoContent, "2s", gone(t, 50*time.Millisecond), 5*time.Second)
	if code != 0 || !strings.Contains(out, "exited after ") {
		t.Errorf("exit %d, output %q; want 0 and \"exited after\"", code, out)
	}
}

func TestWaitExitTooLate(t *testing.T) {
	code, out := waitRun(t, http.StatusNoContent, "100ms", gone(t, 400*time.Millisecond), 5*time.Second)
	if code != 1 || !strings.Contains(out, "still running after ") {
		t.Errorf("exit %d, output %q; want 1 and \"still running after\"", code, out)
	}
}

func TestWaitExitNeverExits(t *testing.T) {
	code, out := waitRun(t, http.StatusNoContent, "200ms", func(int) bool { return true }, 3*time.Second)
	if code != 1 || !strings.Contains(out, "still running after ") {
		t.Errorf("exit %d, output %q; want 1 and \"still running after\"", code, out)
	}
}

// An error answer means the action did not happen: no wait at all.
func TestWaitExitAfterAnError(t *testing.T) {
	calls := 0
	// One call is the check before the request.
	once := func(int) bool {
		calls++
		if calls > 1 {
			t.Error("alive called after a 400")
		}
		return true
	}
	code, out := waitRun(t, http.StatusBadRequest, "5s", once, 3*time.Second)
	if code != 1 || strings.Contains(out, "exited after") || strings.Contains(out, "still running") {
		t.Errorf("exit %d, output %q; want 1 and no wait", code, out)
	}
}

// A pid that is not Firecracker before the request: no request, exit 1,
// never "exited after".
func TestWaitExitNotFirecracker(t *testing.T) {
	var got string
	sock := serve(t, http.StatusNoContent, "", &got)
	var out, errOut bytes.Buffer
	code := run([]string{"-wait-exit", "1", "-within", "5s", sock, "PUT", "/actions", ctrlAltDel},
		&out, &errOut, func(int) bool { return false }, monoNow)
	if code != 1 || strings.Contains(out.String(), "exited after") || got != "" {
		t.Errorf("exit %d, output %q, request %q; want 1, no wait and no request", code, out.String()+errOut.String(), got)
	}
}

func TestIs2xx(t *testing.T) {
	for status, want := range map[string]bool{
		"HTTP/1.1 200 OK":          true,
		"HTTP/1.1 204 No Content":  true,
		"HTTP/1.1 299 X":           true,
		"HTTP/1.1 300 X":           false,
		"HTTP/1.1 400 Bad Request": false,
		"HTTP/1.1 199 X":           false,
		"HTTP/1.1":                 false,
		"":                         false,
	} {
		if got := is2xx(status); got != want {
			t.Errorf("is2xx(%q) = %v, want %v", status, got, want)
		}
	}
}
