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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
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

	maxKeyBytes       = 64
	redactedValue     = "[REDACTED]"
	unstructuredValue = "[UNSTRUCTURED]"
)

// Standard operational log attribute constructors (ADR 0023).
func Component(name string) slog.Attr { return slog.String("component", name) }
func ReqID(id string) slog.Attr       { return slog.String("req_id", id) }
func ErrCode(code string) slog.Attr   { return slog.String("err_code", code) }
func VMIdx(idx int) slog.Attr         { return slog.Int("vm_idx", idx) }
func BootID(id string) slog.Attr      { return slog.String("boot_id", id) }

// Err is the one key for an error value, so every component logs errors
// under "err" and a query needs only that name.
func Err(err error) slog.Attr { return slog.Any("err", err) }

// bootIDPath holds the kernel's random id for the current boot.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

// ReadBootID returns the kernel's random id for the current boot, or "" when
// it cannot be read (no /proc, or not Linux). Logged as boot_id, it tells
// the records of different boots apart in one bug report.
func ReadBootID() string {
	b, err := os.ReadFile(bootIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// bannedSubstrings are matched against keys normalized by lowercasing and
// stripping '-' and '_' (catching githubToken, authtoken, ssh-key, vmName,
// etc.).
var bannedSubstrings = [][]byte{
	[]byte("token"),
	[]byte("secret"),
	[]byte("password"),
	[]byte("passphrase"),
	[]byte("key"),
	[]byte("repo"),
	[]byte("vmname"),
	[]byte("dnsquery"),
	[]byte("dstip"),
	[]byte("home"),
}

// IsBannedKey reports whether key is forbidden in operational logs (ADR 0023).
// Keys are normalized by lowercasing and removing '-' and '_' before substring
// matching.
func IsBannedKey(key string) bool {
	// A stack buffer keeps the check allocation-free for ordinary key lengths;
	// it runs for every attribute of every record.
	var buf [64]byte
	norm := buf[:0]
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '-' || c == '_' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		norm = append(norm, c)
	}
	for _, sub := range bannedSubstrings {
		if bytes.Contains(norm, sub) {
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
	// Uptime, when set, adds "up" to every record: the seconds since boot,
	// with millisecond precision. Unlike "time", it does not jump when the
	// wall clock is set, so it orders early-boot records. It is added with
	// the record's own attributes, so it lands inside any open group.
	Uptime func() time.Duration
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
	h := slog.NewJSONHandler(bw, &slog.HandlerOptions{
		Level:     o.Level,
		AddSource: o.AddSource,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 {
				switch a.Key {
				case slog.LevelKey:
					// slog's own level value: always a short fixed word.
					return a
				case slog.TimeKey:
					// UTC, so records from different machines compare directly.
					if a.Value.Kind() == slog.KindTime {
						return slog.Time(a.Key, a.Value.Time().UTC())
					}
					return a
				case slog.MessageKey, slog.SourceKey:
					// Built-in keys are never banned; still sanitize msg.
					return sanitizeAttr(groups, a, maxStringBytes, o.Strict)
				}
			}
			// Keys usually come from code, but escape them like values so no
			// decoded string carries a control character. ReplaceAttr never
			// sees group names, so those are not escaped.
			a.Key = SanitizeString(a.Key, maxKeyBytes)
			if isBannedInContext(groups, a.Key) {
				if o.Strict {
					panic(fmt.Sprintf("oplog: banned attribute key %q (groups=%v)", a.Key, groups))
				}
				return slog.String(a.Key, redactedValue)
			}
			return sanitizeAttr(groups, a, maxStringBytes, o.Strict)
		},
	})
	if o.Uptime != nil {
		return uptimeHandler{Handler: h, uptime: o.Uptime}
	}
	return h
}

// uptimeHandler adds the "up" attribute to each record (Options.Uptime).
type uptimeHandler struct {
	slog.Handler
	uptime func() time.Duration
}

func (h uptimeHandler) Handle(ctx context.Context, r slog.Record) error {
	up := math.Round(h.uptime().Seconds()*1000) / 1000
	r.AddAttrs(slog.Float64("up", up))
	return h.Handler.Handle(ctx, r)
}

func (h uptimeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return uptimeHandler{Handler: h.Handler.WithAttrs(attrs), uptime: h.uptime}
}

func (h uptimeHandler) WithGroup(name string) slog.Handler {
	return uptimeHandler{Handler: h.Handler.WithGroup(name), uptime: h.uptime}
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
			// A closure, not the method value v.Error: evaluating a method value
			// on a typed-nil pointer panics before safeString's recover runs.
			return slog.String(a.Key, SanitizeString(safeString(v, func() string { return v.Error() }), maxStringBytes))
		case fmt.Stringer:
			return slog.String(a.Key, SanitizeString(safeString(v, func() string { return v.String() }), maxStringBytes))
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

// safeString runs f, which formats v, and turns a panic into "<nil>" for a
// typed-nil pointer v or "!PANIC=..." otherwise, as fmt does.
func safeString(v any, f func() string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			if rv := reflect.ValueOf(v); rv.Kind() == reflect.Pointer && rv.IsNil() {
				out = "<nil>"
				return
			}
			out = fmt.Sprintf("!PANIC=%v", r)
		}
	}()
	return f()
}

// SanitizeString coerces invalid UTF-8, escapes C0 (< 0x20), DEL (0x7f), and
// C1 (U+0080..U+009F, including 8-bit CSI U+009B) control characters, and caps
// the output to maxBytes (when > 0).
func SanitizeString(s string, maxBytes int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	out := s
	if strings.IndexFunc(s, isControl) >= 0 {
		const hex = "0123456789abcdef"
		var b strings.Builder
		b.Grow(len(s) + 8)
		for _, r := range s {
			switch {
			case r < 0x20 || r == 0x7f:
				b.WriteString("\\x")
				b.WriteByte(hex[r>>4])
				b.WriteByte(hex[r&0xf])
			case r >= 0x80 && r <= 0x9f:
				b.WriteString("\\u00")
				b.WriteByte(hex[r>>4])
				b.WriteByte(hex[r&0xf])
			default:
				b.WriteRune(r)
			}
		}
		out = b.String()
	}
	if maxBytes > 0 {
		out = truncateUTF8(out, maxBytes)
	}
	return out
}

// isControl reports the runes SanitizeString escapes: C0, DEL and C1.
func isControl(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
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
	Component string `json:"component,omitempty"`
	BootID    string `json:"boot_id,omitempty"`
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
	var parsed truncatedRecord
	_ = json.Unmarshal(bytes.TrimSpace(orig), &parsed)

	rec := truncatedRecord{
		Time:      SanitizeString(parsed.Time, 64),
		Level:     SanitizeString(parsed.Level, 16),
		Msg:       SanitizeString(parsed.Msg, maxBytes/2),
		Component: SanitizeString(parsed.Component, 64),
		BootID:    SanitizeString(parsed.BootID, 64),
		Truncated: true,
		OrigBytes: len(orig),
	}
	for {
		// Marshal cannot fail: truncatedRecord has only string, bool and int fields.
		b, _ := json.Marshal(rec)
		b = append(b, '\n')
		if len(b) <= maxBytes {
			return b
		}
		if len(rec.Msg) > 16 {
			rec.Msg = truncateUTF8(rec.Msg, len(rec.Msg)/2)
			continue
		}
		// Last resort: json.Marshal can grow a 64-byte field six times
		// (it writes '<' as \u003c), so keep only the fixed fields.
		rec.Msg, rec.Time, rec.Component, rec.BootID = "", "", "", ""
		b, _ = json.Marshal(rec)
		return append(b, '\n')
	}
}
