package oplog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/slogtest"
)

func TestHandlerSlogtest(t *testing.T) {
	var buf bytes.Buffer
	slogtest.Run(t, func(t *testing.T) slog.Handler {
		buf.Reset()
		return NewHandler(&buf, &Options{Level: slog.LevelDebug})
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

func TestSafeHandlerRedactsBannedKeysInProduction(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(NewHandler(&buf, &Options{Strict: false}))

	logger.With("token", "ghp_secret123").
		WithGroup("auth").
		Info("attempt",
			Component("feniced"),
			ReqID("req-1"),
			ErrCode("auth_failed"),
			VMIdx(3),
			slog.String("password", "hunter2"),
			slog.String("github_token", "ghp_other"),
			slog.String("vm_name", "fowl"),
			slog.String("repo", "plumarius/fenice"),
			slog.String("dns_query", "example.com"),
			slog.String("dst_ip", "93.184.216.34"),
			slog.String("home", "/Users/alice"),
			slog.Group("secret", slog.String("nested", "supersecret")),
		)

	raw := buf.String()
	for _, leaked := range []string{"ghp_secret123", "hunter2", "ghp_other", "fowl", "plumarius/fenice", "example.com", "93.184.216.34", "/Users/alice", "supersecret"} {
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
	if auth["password"] != redactedValue || auth["github_token"] != redactedValue {
		t.Errorf("banned attrs not redacted: %v", auth)
	}
	sec := auth["secret"].(map[string]any)
	if sec["nested"] != redactedValue {
		t.Errorf("banned group child not redacted: %v", sec)
	}
}

type secretValuer struct{}

func (secretValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("token", "lazy-secret"))
}

func TestSafeHandlerStrictPanicsOnBannedKey(t *testing.T) {
	cases := []struct {
		name string
		run  func(*slog.Logger)
	}{
		{"direct", func(l *slog.Logger) { l.Info("hi", "token", "abc") }},
		{"with_attrs", func(l *slog.Logger) { l.With("repo", "org/proj").Info("hi") }},
		{"banned_group", func(l *slog.Logger) { l.Info("hi", slog.Group("secret", slog.String("a", "b"))) }},
		{"with_group", func(l *slog.Logger) { l.WithGroup("password").Info("hi", "a", "b") }},
		{"log_valuer", func(l *slog.Logger) { l.Info("hi", "ctx", secretValuer{}) }},
		{"suffix", func(l *slog.Logger) { l.Info("hi", "restic_password", "pw") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := slog.New(NewHandler(&buf, &Options{Strict: true}))
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic for banned key in case %s", tc.name)
				}
			}()
			tc.run(l)
		})
	}
}

func TestSanitizeEscapesANSIAndControlBytes(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, nil))
	l.Info("hello\x1b]52;c;abc\x07\nline2\x7f",
		slog.Any("err", errors.New("bad\x1b[31mred\r\n")),
	)
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if strings.ContainsAny(m["msg"].(string), "\x1b\x07\n\x7f") {
		t.Errorf("control bytes survived in msg: %q", m["msg"])
	}
	if !strings.Contains(m["msg"].(string), `\x1b`) {
		t.Errorf("expected \\x1b escape in msg: %q", m["msg"])
	}
	if strings.ContainsAny(m["err"].(string), "\x1b\r\n") {
		t.Errorf("control bytes survived in err: %q", m["err"])
	}
}

func TestMaxLineBytesProducesValidJSON(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(NewHandler(&buf, &Options{MaxLineBytes: 512}))

	// Log many fields so total serialized JSON exceeds 512 bytes even after per-string capping.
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
}

func TestRingFileRotationAndPartialLineReader(t *testing.T) {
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
	// Both segments must exist and each stay near the 256-byte cap.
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

	// Simulate a concurrent reader seeing an incomplete trailing line without '\n'.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatalf("append partial: %v", err)
	}
	_, _ = f.WriteString(`{"msg":"partial`)
	_ = f.Close()

	lines, err := ReadRingLines(path)
	if err != nil {
		t.Fatalf("ReadRingLines: %v", err)
	}
	if len(lines) == 0 {
		t.Fatal("expected complete lines from ring")
	}
	for i, line := range lines {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Errorf("line %d invalid JSON: %v (%s)", i, err, line)
		}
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
