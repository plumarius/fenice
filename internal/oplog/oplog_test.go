package oplog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/slogtest"
	"time"
)

func TestHandlerSlogtest(t *testing.T) {
	var buf bytes.Buffer
	slogtest.Run(t, func(t *testing.T) slog.Handler {
		buf.Reset()
		// slogtest logs its own short keys and groups.
		return NewHandler(&buf, &Options{Level: slog.LevelDebug, AllowKeys: []string{"a", "b", "c", "e", "k", "G", "H"}})
	}, func(t *testing.T) map[string]any {
		line := bytes.TrimSpace(buf.Bytes())
		if len(line) == 0 {
			return map[string]any{}
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		return m
	})
}

func TestSafeHandlerRedactsUnknownKeysAndUnstructuredAny(t *testing.T) {
	var buf bytes.Buffer
	// "auth" and "cfg" are allowed so the test can look inside them.
	logger := slog.New(NewHandler(&buf, &Options{Strict: false, AllowKeys: []string{"auth", "cfg"}}))

	logger.With("token", "ghp_secret123").
		WithGroup("auth").
		Info("attempt",
			Component("feniced"),
			ReqID("req-1"),
			ErrCode("auth_failed"),
			VMIdx(3),
			slog.String("password", "hunter2"),
			slog.String("githubToken", "ghp_camel"),
			slog.String("authtoken", "ghp_flat"),
			slog.String("ssh-key", "ssh_priv"),
			slog.String("vmName", "fowl"),
			slog.String("repo", "plumarius/fenice"),
			slog.String("dns_query", "example.com"),
			slog.String("dst_ip", "93.184.216.34"),
			slog.String("home", "/Users/alice"),
			slog.Any("cfg", map[string]string{"token": "ghp_in_map"}),
			slog.Group("secret", slog.String("nested", "supersecret")),
		)

	raw := buf.String()
	for _, leaked := range []string{
		"ghp_secret123", "hunter2", "ghp_camel", "ghp_flat", "ssh_priv",
		"fowl", "plumarius/fenice", "example.com", "93.184.216.34",
		"/Users/alice", "ghp_in_map", "supersecret",
	} {
		if strings.Contains(raw, leaked) {
			t.Errorf("log leaked banned value %q in %s", leaked, raw)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &m); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, raw)
	}
	if m["token"] != redactedValue {
		t.Errorf("token = %v, want %q", m["token"], redactedValue)
	}
	auth := m["auth"].(map[string]any)
	if auth["component"] != "feniced" || auth["req_id"] != "req-1" || auth["err_code"] != "auth_failed" {
		t.Errorf("safe attrs corrupted: %v", auth)
	}
	if auth["vm_idx"] != float64(3) {
		t.Errorf("vm_idx = %v, want 3", auth["vm_idx"])
	}
	for _, k := range []string{"password", "githubToken", "authtoken", "ssh-key", "vmName"} {
		if auth[k] != redactedValue {
			t.Errorf("%s = %v, want %q", k, auth[k], redactedValue)
		}
	}
	if auth["cfg"] != unstructuredValue {
		t.Errorf("cfg = %v, want %q", auth["cfg"], unstructuredValue)
	}
	sec := auth["secret"].(map[string]any)
	if sec["nested"] != redactedValue {
		t.Errorf("child of a group that is not allowed was not redacted: %v", sec)
	}
}

func TestUnknownGroupRedactsAllowedKeys(t *testing.T) {
	var buf bytes.Buffer
	slog.New(NewHandler(&buf, nil)).WithGroup("vm").Info("x", Component("init"), slog.String("line", "fowl"))
	if strings.Contains(buf.String(), "fowl") || strings.Contains(buf.String(), `"init"`) {
		t.Errorf("group %q is not allowed, but its attributes leaked: %s", "vm", buf.String())
	}
}

func TestAllowedKeysPass(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, &Options{Strict: true}))
	l.Info("ok", Component("init"), ReqID("r"), ErrCode("E"), VMIdx(1), slog.String("event", "e"),
		Err(errors.New("boom")), BootID("b"), slog.Float64("up", 1), slog.Bool("healthy", true), slog.String("line", "l"))
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for k := range allowedKeys {
		if m[k] == nil || m[k] == redactedValue {
			t.Errorf("allowed key %q = %v", k, m[k])
		}
	}
}

type secretValuer struct{}

func (secretValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("token", "lazy-secret"))
}

func TestSafeHandlerStrictPanicsOnUnknownKeyAndUnstructuredAny(t *testing.T) {
	cases := []struct {
		name string
		run  func(*slog.Logger)
	}{
		{"direct", func(l *slog.Logger) { l.Info("hi", "token", "abc") }},
		{"camel_case", func(l *slog.Logger) { l.Info("hi", "githubToken", "abc") }},
		{"hyphenated", func(l *slog.Logger) { l.Info("hi", "ssh-key", "abc") }},
		{"flat_substring", func(l *slog.Logger) { l.Info("hi", "authtoken", "abc") }},
		{"vm_name_camel", func(l *slog.Logger) { l.Info("hi", "vmName", "fowl") }},
		{"with_attrs", func(l *slog.Logger) { l.With("repo", "org/proj").Info("hi") }},
		{"banned_group", func(l *slog.Logger) { l.Info("hi", slog.Group("secret", slog.String("a", "b"))) }},
		{"with_group", func(l *slog.Logger) { l.WithGroup("password").Info("hi", "a", "b") }},
		{"log_valuer", func(l *slog.Logger) { l.Info("hi", "ctx", secretValuer{}) }},
		{"unknown_key", func(l *slog.Logger) { l.Info("hi", "ms", 1200) }},
		{"ip_key", func(l *slog.Logger) { l.Info("hi", "router", "192.168.1.1") }},
		{"unstructured_map", func(l *slog.Logger) { l.Info("hi", slog.Any("line", map[string]string{"a": "b"})) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := slog.New(NewHandler(&buf, &Options{Strict: true}))
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic in case %s", tc.name)
				}
			}()
			tc.run(l)
		})
	}
}

func TestAddSourceAllowedWithStrict(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, &Options{Strict: true, AddSource: true}))
	l.Info("with source", Component("init"))
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if _, ok := m["source"].(map[string]any); !ok {
		t.Fatalf("expected source object, got %v", m["source"])
	}
}

func TestSanitizeEscapesC0DELAndC1ControlChars(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, nil))
	l.Info("hello\x1b]52;c;abc\x07\nline2\x7f\u009b2J",
		slog.Any("err", errors.New("bad\x1b[31mred\r\n\u0085next")),
	)
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	msg := m["msg"].(string)
	if strings.ContainsAny(msg, "\x1b\x07\n\x7f\u009b") {
		t.Errorf("control chars survived in msg: %q", msg)
	}
	if !strings.Contains(msg, `\x1b`) || !strings.Contains(msg, `\u009b`) {
		t.Errorf("expected \\x1b and \\u009b escapes in msg: %q", msg)
	}
	errStr := m["err"].(string)
	if strings.ContainsAny(errStr, "\x1b\r\n\u0085") {
		t.Errorf("control chars survived in err: %q", errStr)
	}
	if !strings.Contains(errStr, `\u0085`) {
		t.Errorf("expected \\u0085 escape in err: %q", errStr)
	}
}

func TestMaxLineBytesProducesValidJSON(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, &Options{MaxLineBytes: 512})).With(Component("init"), BootID("b-1"))

	var args []any
	for i := range 40 {
		args = append(args, slog.String("field_"+string(rune('a'+i%26))+string(rune('0'+i/26)), strings.Repeat("x", 100)))
	}
	l.Info("huge event "+strings.Repeat("y", 400), args...)

	line := buf.Bytes()
	if len(line) > 512 {
		t.Fatalf("line length = %d, want <= 512", len(line))
	}
	if line[len(line)-1] != '\n' {
		t.Fatalf("missing trailing newline: %q", line)
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(line), &m); err != nil {
		t.Fatalf("truncated line is not valid JSON: %v (%s)", err, line)
	}
	if m["truncated"] != true {
		t.Errorf("expected truncated=true, got %v", m)
	}
	if m["component"] != "init" || m["boot_id"] != "b-1" {
		t.Errorf("truncated record lost component or boot_id: %v", m)
	}
}

func TestRingFileRotationAndCorruptLineSkipping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "init.ndjson")
	ring, err := OpenRingFile(path, 256)
	if err != nil {
		t.Fatalf("OpenRingFile: %v", err)
	}
	l := slog.New(NewHandler(ring, nil))
	for i := range 20 {
		l.Info("boot step", Component("init"), VMIdx(i))
	}
	if err := ring.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	info0, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat active: %v", err)
	}
	info1, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("stat rotated: %v", err)
	}
	if info0.Size() > 512 || info1.Size() > 512 {
		t.Fatalf("segment sizes exceeded bound: active=%d rotated=%d", info0.Size(), info1.Size())
	}

	// Simulate both a corrupt complete line and an incomplete trailing fragment.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatalf("append corrupt: %v", err)
	}
	_, _ = f.WriteString("{broken json\n{\"msg\":\"partial")
	_ = f.Close()

	lines, err := ReadRingLines(path)
	if err != nil {
		t.Fatalf("ReadRingLines: %v", err)
	}
	if len(lines) == 0 {
		t.Fatal("expected valid lines from ring")
	}
	for i, line := range lines {
		if !json.Valid(line) {
			t.Errorf("line %d invalid JSON: %s", i, line)
		}
	}
}

func TestRingFileRecoversAfterFailedRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "init.ndjson")
	ring, err := OpenRingFile(path, 64)
	if err != nil {
		t.Fatalf("OpenRingFile: %v", err)
	}
	defer func() { _ = ring.Close() }()

	// Block rename to <path>.1 by placing a non-empty directory there.
	blocker := filepath.Join(path+".1", "keep")
	if err := os.MkdirAll(filepath.Dir(blocker), 0o750); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}

	line := []byte(`{"msg":"first record that fills segment"}` + "\n")
	if _, err := ring.Write(line); err != nil {
		t.Fatalf("first write: %v", err)
	}
	// Second write triggers rotation, which must fail without permanently closing the ring.
	if _, err := ring.Write(line); err == nil {
		t.Fatal("expected rotation error while blocker directory exists")
	}
	if ring.Dropped() != 1 {
		t.Fatalf("Dropped() = %d, want 1", ring.Dropped())
	}

	// Remove the blocker and verify the next write succeeds and rotates cleanly.
	if err := os.RemoveAll(path + ".1"); err != nil {
		t.Fatalf("remove blocker: %v", err)
	}
	after := []byte(`{"msg":"recovered after failed rotation"}` + "\n")
	if _, err := ring.Write(after); err != nil {
		t.Fatalf("write after recovery failed: %v", err)
	}
	lines, err := ReadRingLines(path)
	if err != nil {
		t.Fatalf("ReadRingLines: %v", err)
	}
	if len(lines) < 2 || !bytes.Contains(lines[len(lines)-1], []byte("recovered after failed rotation")) {
		t.Fatalf("expected recovered record in %q", lines)
	}
}

func TestMultiHandlerFanOut(t *testing.T) {
	var a, b bytes.Buffer
	h := slog.NewMultiHandler(
		NewHandler(&a, nil),
		NewHandler(&b, nil),
	)
	l := slog.New(h)
	l.LogAttrs(context.Background(), slog.LevelInfo, "fanout", Component("init"))
	if a.Len() == 0 || b.Len() == 0 {
		t.Fatalf("expected output in both sinks: a=%d b=%d", a.Len(), b.Len())
	}
}

func TestAtomicWriteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "health.json")
	if err := AtomicWriteFile(path, []byte(`{"healthy":true}`), 0o640); err != nil {
		t.Fatalf("AtomicWriteFile: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != `{"healthy":true}` {
		t.Errorf("got %q", got)
	}
}

type valueErr struct{}

func (valueErr) Error() string { return "e" }

type valueStringer struct{}

func (valueStringer) String() string { return "s" }

type panicErr struct{}

func (panicErr) Error() string { panic("boom-err") }

type panicStringer struct{}

func (panicStringer) String() string { panic("boom-str") }

func TestSafeHandlerRecoversTypedNilAndPanickingErrorOrStringer(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, &Options{Strict: true, AllowKeys: []string{"nil_err", "nil_str", "panic_err", "panic_str"}}))

	var nilErr *valueErr
	var nilStr *valueStringer
	l.Error("recover",
		slog.Any("nil_err", error(nilErr)),
		slog.Any("nil_str", fmt.Stringer(nilStr)),
		slog.Any("panic_err", error(panicErr{})),
		slog.Any("panic_str", fmt.Stringer(panicStringer{})),
	)

	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &m); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, buf.String())
	}
	if m["nil_err"] != "<nil>" {
		t.Errorf("nil_err = %v, want <nil>", m["nil_err"])
	}
	if m["nil_str"] != "<nil>" {
		t.Errorf("nil_str = %v, want <nil>", m["nil_str"])
	}
	if !strings.Contains(m["panic_err"].(string), "!PANIC=boom-err") {
		t.Errorf("panic_err = %v", m["panic_err"])
	}
	if !strings.Contains(m["panic_str"].(string), "!PANIC=boom-str") {
		t.Errorf("panic_str = %v", m["panic_str"])
	}
}

func TestUptimeAndUTCTime(t *testing.T) {
	var buf bytes.Buffer
	uptime := func() time.Duration { return 4210600 * time.Microsecond }
	slog.New(NewHandler(&buf, &Options{Uptime: uptime})).Info("uplink ready", slog.String("ifname", "eth0"))

	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["up"] != 4.211 {
		t.Errorf("up = %v, want 4.211", m["up"])
	}
	ts, _ := m["time"].(string)
	if !strings.HasSuffix(ts, "Z") {
		t.Errorf("time = %q, want UTC with a Z suffix", ts)
	}
}

func TestErrUsesTheErrKey(t *testing.T) {
	var buf bytes.Buffer
	slog.New(NewHandler(&buf, nil)).Error("attach", Err(errors.New("no space")))
	if !strings.Contains(buf.String(), `"err":"no space"`) {
		t.Errorf("got %s, want \"err\":\"no space\"", buf.String())
	}
}

func TestReadBootID(t *testing.T) {
	old := bootIDPath
	t.Cleanup(func() { bootIDPath = old })

	bootIDPath = filepath.Join(t.TempDir(), "boot_id")
	if got := ReadBootID(); got != "" {
		t.Errorf("missing file: ReadBootID() = %q, want empty", got)
	}
	if err := os.WriteFile(bootIDPath, []byte("6f1c2d3e-aaaa-bbbb-cccc-1234567890ab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadBootID(); got != "6f1c2d3e-aaaa-bbbb-cccc-1234567890ab" {
		t.Errorf("ReadBootID() = %q", got)
	}
}

// FuzzHandler checks the handler's promises for any message, key and value:
// each record is one valid JSON line within MaxLineBytes, and no decoded
// string holds a C0, DEL or C1 control character.
func FuzzHandler(f *testing.F) {
	f.Add("plain", "k", "v", 0)
	f.Add("bad\x1b[2Jtext", "githubToken", "v\u009b31m", 0)
	f.Add(strings.Repeat("<", 3000), "field", strings.Repeat("\x00", 3000), 1)
	f.Add("\xff\xfe", "\x1b", "\r\n", 2)
	f.Fuzz(func(t *testing.T, msg, key, val string, extra int) {
		var buf bytes.Buffer
		l := slog.New(NewHandler(&buf, &Options{MaxLineBytes: 256 + (extra&7)*512})).With(Component("init"))
		l.Info(msg, slog.String(key, val), Err(errors.New(val)))

		out := buf.Bytes()
		max := 256 + (extra&7)*512
		if len(out) > max {
			t.Fatalf("line is %d bytes, cap %d", len(out), max)
		}
		if bytes.Count(out, []byte("\n")) != 1 || out[len(out)-1] != '\n' {
			t.Fatalf("not exactly one line: %q", out)
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("invalid JSON: %v: %q", err, out)
		}
		checkNoControl(t, m)
	})
}

func checkNoControl(t *testing.T, v any) {
	t.Helper()
	switch v := v.(type) {
	case string:
		if strings.IndexFunc(v, isControl) >= 0 {
			t.Fatalf("control character survived: %q", v)
		}
	case map[string]any:
		for k, x := range v {
			checkNoControl(t, k)
			checkNoControl(t, x)
		}
	}
}

func TestScrubAddrs(t *testing.T) {
	cases := []struct{ in, want string }{
		{"uplink: eth0 192.168.1.23/24 router=192.168.1.1 dns=[192.168.1.1 fd00::1]",
			"uplink: eth0 [ip]/24 router=[ip] dns=[[ip] [ip]]"},
		{"error: uplink: no address after 30s, router 10.0.0.1.", "error: uplink: no address after 30s, router [ip]."},
		{"sntp: 162.159.200.1:123: timeout", "sntp: [ip]:123: timeout"},
		{"peer [fe80::1%eth0]:53 id:10.0.0.7", "peer [[ip]%eth0]:53 id:[ip]"},
		{"link eth0 aa:bb:cc:dd:ee:ff up", "link eth0 [mac] up"},
		{"peer aa-bb-cc-dd-ee-ff up, bridge 0000.5e00.5301", "peer [mac] up, bridge [mac]"},
		{"nat 10.0.0.1:10.0.0.2", "nat [ip]:[ip]"},
		{"no addresses here: 12:30:45, v1.2, deadbeef, 4.21s, 2026-12-18, error::",
			"no addresses here: 12:30:45, v1.2, deadbeef, 4.21s, 2026-12-18, error::"},
	}
	for _, c := range cases {
		if got := ScrubAddrs(c.in); got != c.want {
			t.Errorf("ScrubAddrs(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestHandlerScrubsAddrsInMsgValuesAndErrors(t *testing.T) {
	var buf bytes.Buffer
	slog.New(NewHandler(&buf, nil)).Error("uplink: router=192.168.1.1",
		slog.String("line", "dns 1.1.1.1"), Err(errors.New("dial 10.0.0.1:53: refused")))
	for _, ip := range []string{"192.168.1.1", "1.1.1.1", "10.0.0.1"} {
		if strings.Contains(buf.String(), ip) {
			t.Errorf("address %s leaked: %s", ip, buf.String())
		}
	}
}

// FuzzScrubAddrs puts a random IPv4, IPv6 or MAC address between random
// words and checks that ScrubAddrs removes it. The words end and start with
// a byte that cannot be part of an address, as in real log text.
func FuzzScrubAddrs(f *testing.F) {
	f.Add([]byte{192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(0), "router=", " up")
	f.Add([]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, uint8(1), "addr ", "%eth0")
	f.Add([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(2), "mac ", "")
	f.Fuzz(func(t *testing.T, raw []byte, kind uint8, before, after string) {
		var b [16]byte
		copy(b[:], raw)
		var addr string
		switch kind % 3 {
		case 0:
			addr = netip.AddrFrom4([4]byte(b[:4])).String()
		case 1:
			addr = netip.AddrFrom16(b).String()
		default:
			addr = net.HardwareAddr(b[:6]).String()
		}
		if before != "" && isAddrByte(before[len(before)-1]) || after != "" && isAddrByte(after[0]) {
			t.Skip()
		}
		if addr == "::" {
			t.Skip() // the unspecified address is left alone on purpose
		}
		if strings.Contains(before, addr) || strings.Contains(after, addr) {
			t.Skip() // the check below could not tell the copies apart
		}
		if got := ScrubAddrs(before + addr + after); strings.Contains(got, addr) {
			t.Fatalf("address %s survived: %q", addr, got)
		}
	})
}

// A caller's attribute that reuses a built-in key name (time, level, msg,
// source, or a source child with AddSource) must still meet the allowlist.
func TestCallerBuiltinKeyNamesAreChecked(t *testing.T) {
	for _, key := range []string{"time", "level", "msg", "source", "file", "function"} {
		t.Run(key, func(t *testing.T) {
			var buf bytes.Buffer
			l := slog.New(NewHandler(&buf, &Options{Strict: true, AddSource: true}))
			defer func() {
				if recover() == nil {
					t.Fatalf("attribute %q was not checked: %s", key, buf.String())
				}
			}()
			l.Info("x", slog.String(key, "ghp_secret"))
		})
	}

	// The built-ins themselves still pass, with their usual types.
	var buf bytes.Buffer
	slog.New(NewHandler(&buf, &Options{Strict: true, AddSource: true})).Warn("hello 10.0.0.1")
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["level"] != "WARN" || m["msg"] != "hello [ip]" || m["time"] == nil {
		t.Errorf("built-ins changed: %v", m)
	}
	if src, _ := m["source"].(map[string]any); src["file"] == nil {
		t.Errorf("source = %v, want a file", m["source"])
	}
}
