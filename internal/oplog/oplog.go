// Package oplog configures structured operational log/slog logging for
// fenice-init, feniced, and fenice (ADR 0023).
//
// Operational logs stay strictly separate from per-VM traffic logs (nflog and
// feniced dns-worker). Every JSON record is capped at MaxLineBytes, escapes
// C0/DEL/C1 control and ANSI bytes, and enforces handler-level banned-key and
// unstructured-value guards so banned attributes and arbitrary maps/structs do
// not enter the stream; callers must still keep secrets, tokens, VM/repo names,
// and LAN addresses out of free-text log messages.
package oplog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strings"
)

const (
	// MaxLineBytes is the hard byte limit of one NDJSON operational log line,
	// including its trailing newline.
	MaxLineBytes = 4096

	// DefaultRingSegmentBytes is the per-file cap for the two-segment
	// /run/fenice/init.ndjson rotating ring (2 * 256 KiB = 512 KiB total).
	DefaultRingSegmentBytes = 256 * 1024

	// RunDir holds fenice-init's early-boot handoff files on tmpfs.
	RunDir = "/run/fenice"
	// InitLogPath is fenice-init's rotating NDJSON operational log on tmpfs.
	InitLogPath = "/run/fenice/init.ndjson"
	// HealthPath is fenice-init's structured Health line and Proof snapshot.
	HealthPath = "/run/fenice/health.json"

	redactedValue     = "[REDACTED]"
	unstructuredValue = "[UNSTRUCTURED]"
)

// Standard operational log attribute constructors (ADR 0023).
func Component(name string) slog.Attr { return slog.String("component", name) }
func ReqID(id string) slog.Attr       { return slog.String("req_id", id) }
func ErrCode(code string) slog.Attr   { return slog.String("err_code", code) }
func VMIdx(idx int) slog.Attr         { return slog.Int("vm_idx", idx) }

// bannedSubstrings are matched against keys normalized by lowercasing and
// stripping '-' and '_' (catching githubToken, authtoken, ssh-key, vmName,
// etc.).
var bannedSubstrings = []string{
	"token",
	"secret",
	"password",
	"passphrase",
	"key",
	"repo",
	"vmname",
	"dnsquery",
	"dstip",
	"home",
}

func normalizeKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '-' || c == '_' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// IsBannedKey reports whether key is forbidden in operational logs (ADR 0023).
// Keys are normalized by lowercasing and removing '-' and '_' before substring
// matching.
func IsBannedKey(key string) bool {
	norm := normalizeKey(key)
	for _, sub := range bannedSubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

// Options configures a SafeHandler returned by NewHandler.
type Options struct {
	// Level is the minimum log level (defaults to slog.LevelInfo).
	Level slog.Leveler
	// AddSource includes file/line metadata when true.
	AddSource bool
	// Strict panics when a banned key or unstructured KindAny value is logged.
	// Set Strict only in tests; never enable it in PID 1 or production binaries.
	Strict bool
	// MaxLineBytes overrides MaxLineBytes when > 0 (clamped to >= 256).
	MaxLineBytes int
}

// NewHandler returns a slog.Handler wrapping stdlib slog.NewJSONHandler with
// banned-key enforcement, KindAny rejection, control/ANSI escaping, and a
// valid-JSON line cap.
func NewHandler(w io.Writer, opts *Options) slog.Handler {
	var o Options
	if opts != nil {
		o = *opts
	}
	maxBytes := o.MaxLineBytes
	if maxBytes <= 0 {
		maxBytes = MaxLineBytes
	}
	if maxBytes < 256 {
		maxBytes = 256
	}
	maxStringBytes := maxBytes / 2

	bw := &boundedLineWriter{w: w, maxBytes: maxBytes}
	return slog.NewJSONHandler(bw, &slog.HandlerOptions{
		Level:     o.Level,
		AddSource: o.AddSource,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if isBannedInContext(groups, a.Key) {
				if o.Strict {
					panic(fmt.Sprintf("oplog: banned attribute key %q (groups=%v)", a.Key, groups))
				}
				return slog.String(a.Key, redactedValue)
			}
			return sanitizeAttr(groups, a, maxStringBytes, o.Strict)
		},
	})
}

func isBannedInContext(groups []string, key string) bool {
	if IsBannedKey(key) {
		return true
	}
	for _, g := range groups {
		if IsBannedKey(g) {
			return true
		}
	}
	return false
}

func sanitizeAttr(groups []string, a slog.Attr, maxStringBytes int, strict bool) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, SanitizeString(a.Value.String(), maxStringBytes))
	case slog.KindAny:
		val := a.Value.Any()
		if val == nil {
			return a
		}
		// Allow slog's own *slog.Source when AddSource is enabled.
		if _, ok := val.(*slog.Source); ok && len(groups) == 0 && a.Key == slog.SourceKey {
			return a
		}
		switch v := val.(type) {
		case error:
			return slog.String(a.Key, SanitizeString(safeError(v), maxStringBytes))
		case fmt.Stringer:
			return slog.String(a.Key, SanitizeString(safeStringer(v), maxStringBytes))
		default:
			// Arbitrary maps/structs would bypass ReplaceAttr via json.Marshal.
			if strict {
				panic(fmt.Sprintf("oplog: unstructured KindAny value for key %q (%T)", a.Key, val))
			}
			return slog.String(a.Key, unstructuredValue)
		}
	}
	return a
}

func safeError(e error) (out string) {
	defer func() {
		if r := recover(); r != nil {
			if rv := reflect.ValueOf(e); rv.Kind() == reflect.Pointer && rv.IsNil() {
				out = "<nil>"
				return
			}
			out = fmt.Sprintf("!PANIC=%v", r)
		}
	}()
	return e.Error()
}

func safeStringer(s fmt.Stringer) (out string) {
	defer func() {
		if r := recover(); r != nil {
			if rv := reflect.ValueOf(s); rv.Kind() == reflect.Pointer && rv.IsNil() {
				out = "<nil>"
				return
			}
			out = fmt.Sprintf("!PANIC=%v", r)
		}
	}()
	return s.String()
}

// SanitizeString coerces invalid UTF-8, escapes C0 (< 0x20), DEL (0x7f), and
// C1 (U+0080..U+009F, including 8-bit CSI U+009B) control characters, and caps
// the output to maxBytes (when > 0).
func SanitizeString(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if maxBytes > 0 && len(out) > maxBytes {
		return truncateUTF8(out, maxBytes)
	}
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return s[:maxBytes]
	}
	limit := maxBytes - len(ellipsis)
	// Walk back off any UTF-8 continuation bytes so the cut stays valid UTF-8.
	for limit > 0 && (s[limit]&0xc0) == 0x80 {
		limit--
	}
	return s[:limit] + ellipsis
}

// boundedLineWriter guarantees every line written to w is valid JSON of at
// most maxBytes bytes (including the trailing newline).
type boundedLineWriter struct {
	w        io.Writer
	maxBytes int
}

type truncatedRecord struct {
	Time      string `json:"time,omitempty"`
	Level     string `json:"level,omitempty"`
	Msg       string `json:"msg"`
	Truncated bool   `json:"truncated"`
	OrigBytes int    `json:"orig_bytes"`
}

func (bw *boundedLineWriter) Write(p []byte) (int, error) {
	if len(p) <= bw.maxBytes {
		return bw.w.Write(p)
	}
	fallback := buildTruncatedLine(p, bw.maxBytes)
	if _, err := bw.w.Write(fallback); err != nil {
		return 0, err
	}
	return len(p), nil
}

func buildTruncatedLine(orig []byte, maxBytes int) []byte {
	var parsed struct {
		Time  string `json:"time"`
		Level string `json:"level"`
		Msg   string `json:"msg"`
	}
	_ = json.Unmarshal(bytes.TrimSpace(orig), &parsed)

	rec := truncatedRecord{
		Time:      SanitizeString(parsed.Time, 64),
		Level:     SanitizeString(parsed.Level, 16),
		Msg:       SanitizeString(parsed.Msg, maxBytes/2),
		Truncated: true,
		OrigBytes: len(orig),
	}
	for {
		b, err := json.Marshal(rec)
		if err != nil {
			return []byte("{\"msg\":\"log truncated\",\"truncated\":true}\n")
		}
		b = append(b, '\n')
		if len(b) <= maxBytes {
			return b
		}
		if len(rec.Msg) > 16 {
			rec.Msg = truncateUTF8(rec.Msg, len(rec.Msg)/2)
			continue
		}
		rec.Msg = ""
		rec.Time = ""
		b, _ = json.Marshal(rec)
		return append(b, '\n')
	}
}
