// Package oplog configures structured operational log/slog logging for
// fenice-init, feniced, and fenice (ADR 0023).
//
// Operational logs stay strictly separate from per-VM traffic logs (nflog and
// feniced dns-worker). Every JSON record is capped at MaxLineBytes, escapes
// control and ANSI bytes, and enforces a handler-level banned-key guard so
// secrets, tokens, VM names, repo names, and traffic payloads never enter the
// operational log stream.
package oplog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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

	redactedValue = "[REDACTED]"
)

// Standard operational log attribute constructors (ADR 0023).
func Component(name string) slog.Attr { return slog.String("component", name) }
func ReqID(id string) slog.Attr       { return slog.String("req_id", id) }
func ErrCode(code string) slog.Attr   { return slog.String("err_code", code) }
func VMIdx(idx int) slog.Attr         { return slog.Int("vm_idx", idx) }

// bannedExact lists attribute and group keys forbidden in operational logs.
var bannedExact = map[string]struct{}{
	"token":       {},
	"secret":      {},
	"password":    {},
	"passphrase":  {},
	"key":         {},
	"api_key":     {},
	"private_key": {},
	"ssh_key":     {},
	"repo":        {},
	"vm_name":     {},
	"dns_query":   {},
	"dst_ip":      {},
	"home":        {},
}

// bannedSuffixes catches compound secret keys such as github_token or restic_password.
var bannedSuffixes = []string{
	"_token",
	"_secret",
	"_password",
	"_passphrase",
}

// IsBannedKey reports whether key is forbidden in operational logs (ADR 0023).
func IsBannedKey(key string) bool {
	lower := strings.ToLower(key)
	if _, ok := bannedExact[lower]; ok {
		return true
	}
	for _, suf := range bannedSuffixes {
		if strings.HasSuffix(lower, suf) {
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
	// Strict panics when a banned key is logged. Set Strict only in tests;
	// never enable it in PID 1 or production binaries.
	Strict bool
	// MaxLineBytes overrides MaxLineBytes when > 0 (clamped to >= 256).
	MaxLineBytes int
}

// NewHandler returns a slog.Handler wrapping stdlib slog.NewJSONHandler with
// banned-key enforcement, control/ANSI escaping, and a valid-JSON line cap.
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
			return sanitizeAttr(a, maxStringBytes)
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

func sanitizeAttr(a slog.Attr, maxStringBytes int) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, SanitizeString(a.Value.String(), maxStringBytes))
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case error:
			return slog.String(a.Key, SanitizeString(v.Error(), maxStringBytes))
		case fmt.Stringer:
			return slog.String(a.Key, SanitizeString(v.String(), maxStringBytes))
		}
	}
	return a
}

// SanitizeString coerces invalid UTF-8, escapes control and ANSI bytes
// (< 0x20, 0x7f, including 0x1b), and caps the output to maxBytes (when > 0).
func SanitizeString(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			fmt.Fprintf(&b, "\\x%02x", c)
			continue
		}
		b.WriteByte(c)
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
