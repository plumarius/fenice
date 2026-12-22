// Package oplog configures structured operational log/slog logging for
// fenice-init, feniced, and fenice (ADR 0023).
//
// Operational logs stay strictly separate from per-VM traffic logs (nflog and
// feniced dns-worker). The handler from NewHandler:
//
//   - redacts every attribute whose key or group is not on the allowlist,
//     and every map or struct value, which would skip these checks;
//   - replaces IP and MAC addresses in every string, msg included, with
//     "[ip]" and "[mac]" (ScrubAddrs);
//   - escapes C0, DEL and C1 control characters in keys and values. JSON
//     alone would make the file safe; the extra escaping keeps the text
//     safe after decoding too, as in jq -r .msg, so msg does not keep the
//     exact original bytes;
//   - caps each record at MaxLineBytes.
//
// Callers must still keep secrets, tokens and VM or repo names out of
// free-text messages: no rule can find those in plain text.
package oplog

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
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

// allowedKeys are the attribute keys and group names an operational record
// may carry (ADR 0023: a typed allowlist, not a list of banned words). Any
// other key is redacted, or panics under Options.Strict, so a new field is
// added here on purpose, after someone checked it holds no secret, VM name or
// address.
var allowedKeys = map[string]bool{
	"component": true,
	"req_id":    true,
	"err_code":  true,
	"vm_idx":    true,
	"event":     true,
	"err":       true,
	"boot_id":   true,
	"up":        true,
	"healthy":   true,
	"line":      true,
	"n":         true, // a count, see ReportDrops
}

// Options configures a SafeHandler returned by NewHandler.
type Options struct {
	// Level is the minimum log level (defaults to slog.LevelInfo).
	Level slog.Leveler
	// AddSource includes file/line metadata when true.
	AddSource bool
	// Strict panics when a key that is not allowed or an unstructured KindAny
	// value is logged.
	// Set Strict only in tests; never enable it in PID 1 or production binaries.
	Strict bool
	// MaxLineBytes overrides MaxLineBytes when > 0 (clamped to >= 256).
	MaxLineBytes int
	// Uptime, when set, adds "up" to every record: the seconds since boot,
	// with millisecond precision. Unlike "time", it does not jump when the
	// wall clock is set, so it orders early-boot records. It is added with
	// the record's own attributes, so it lands inside any open group.
	Uptime func() time.Duration

	// allowKeys adds keys for one handler. It is unexported on purpose:
	// production code adds keys to allowedKeys, so tests alone use it.
	allowKeys []string
}

// NewHandler returns a slog.Handler that wraps slog.NewJSONHandler with the
// checks in the package doc: the key allowlist, address scrubbing, escaping
// of control characters, and the MaxLineBytes cap.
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
	allowed := allowedKeys
	if len(o.allowKeys) > 0 {
		allowed = maps.Clone(allowedKeys)
		for _, k := range o.allowKeys {
			allowed[k] = true
		}
	}

	bw := &boundedLineWriter{w: w, maxBytes: maxBytes}
	h := slog.NewJSONHandler(bw, &slog.HandlerOptions{
		Level:     o.Level,
		AddSource: o.AddSource,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if groups == nil {
				// slog passes nil groups only for its own built-in attributes
				// (time, level, msg, and source with its keys); a caller's
				// attribute, even at the top level, gets a non-nil slice.
				// TestCallerBuiltinKeyNamesAreChecked guards this.
				switch a.Key {
				case slog.LevelKey:
					return a // a slog.Level: always a short fixed word
				case slog.TimeKey:
					// UTC, so records from different machines compare directly.
					if a.Value.Kind() == slog.KindTime {
						return slog.Time(a.Key, a.Value.Time().UTC())
					}
				case slog.SourceKey:
					if _, ok := a.Value.Any().(*slog.Source); ok {
						return a // AddSource: slog writes it as a group of plain keys
					}
				}
				return sanitizeAttr(a, maxStringBytes, o.Strict)
			}
			if a.Equal(slog.Attr{}) {
				// slog drops an empty Attr after ReplaceAttr; keep it empty.
				return a
			}
			// Keys usually come from code, but escape them like values so no
			// decoded string carries a control character. ReplaceAttr never
			// sees group names, so those are not escaped.
			a.Key = SanitizeString(a.Key, maxKeyBytes)
			if !isAllowed(allowed, groups, a.Key) {
				if o.Strict {
					panic(fmt.Sprintf("oplog: attribute key %q (groups=%v) is not on the allowlist", a.Key, groups))
				}
				return slog.String(a.Key, redactedValue)
			}
			return sanitizeAttr(a, maxStringBytes, o.Strict)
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
	// Whole milliseconds divided once, so the float prints short: 1.68,
	// not the 1.6800000000000002 that Duration.Seconds gives.
	ms := h.uptime().Round(time.Millisecond).Milliseconds()
	r.AddAttrs(slog.Float64("up", float64(ms)/1000))
	return h.Handler.Handle(ctx, r)
}

func (h uptimeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return uptimeHandler{Handler: h.Handler.WithAttrs(attrs), uptime: h.uptime}
}

func (h uptimeHandler) WithGroup(name string) slog.Handler {
	return uptimeHandler{Handler: h.Handler.WithGroup(name), uptime: h.uptime}
}

// isAllowed reports whether key and every enclosing group name are allowed.
func isAllowed(allowed map[string]bool, groups []string, key string) bool {
	if !allowed[key] {
		return false
	}
	for _, g := range groups {
		if !allowed[g] {
			return false
		}
	}
	return true
}

func sanitizeAttr(a slog.Attr, maxStringBytes int, strict bool) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, cleanString(a.Value.String(), maxStringBytes))
	case slog.KindAny:
		val := a.Value.Any()
		if val == nil {
			return a
		}
		switch v := val.(type) {
		case error:
			// A closure, not the method value v.Error: evaluating a method value
			// on a typed-nil pointer panics before safeString's recover runs.
			return slog.String(a.Key, cleanString(safeString(v, func() string { return v.Error() }), maxStringBytes))
		case fmt.Stringer:
			return slog.String(a.Key, cleanString(safeString(v, func() string { return v.String() }), maxStringBytes))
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

// cleanString removes addresses from s, then escapes and caps it.
//
// Only a prefix of s is scrubbed, which bounds the cost for a huge string,
// such as command output in an error. The output stays the same: a
// replacement shrinks text at most 16 times (a 64-byte address becomes
// "[ip]"), so the prefix still fills maxBytes, and the scan looks ahead at
// most maxAddrLen+1 bytes, so the cut changes nothing before the cap.
func cleanString(s string, maxBytes int) string {
	if lim := 16*maxBytes + 2*maxAddrLen; len(s) > lim {
		s = s[:lim]
	}
	return SanitizeString(ScrubAddrs(s), maxBytes)
}

// ScrubAddrs replaces every IP address in s with "[ip]" and every MAC
// address with "[mac]". Free text such as msg cannot be held to the key
// allowlist, so this is a second layer that keeps LAN addresses out of the
// stream (ADR 0023). A token counts as an address when net/netip or
// net.ParseMAC parses it, so a version string like 1.2.3.4 is replaced too,
// and so is "::" in text such as "error::".
//
//	"uplink: eth0 192.168.1.23/24 router=192.168.1.1:53" -> "uplink: eth0 [ip]/24 router=[ip]:53"
func ScrubAddrs(s string) string {
	if !strings.ContainsAny(s, ".:-") {
		return s
	}
	var b strings.Builder // used only once an address is found
	last := 0
	for i := 0; i < len(s); {
		if !isAddrByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isAddrByte(s[j]) {
			j++
		}
		if tok, ok := scrubToken(s[i:j]); ok {
			if b.Len() == 0 {
				b.Grow(len(s))
			}
			b.WriteString(s[last:i])
			b.WriteString(tok)
			last = j
		}
		i = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// maxAddrLen is longer than any address form ScrubAddrs replaces: an IPv6
// address with a zone, or a 20-byte MAC address (59 bytes).
const maxAddrLen = 64

// isAddrByte reports the bytes an IP or MAC address token is made of.
func isAddrByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || isAddrSep(c)
}

func isAddrSep(c byte) bool { return c == ':' || c == '.' || c == '-' }

// scrubToken returns tok, a run of address bytes, with each address
// replaced, and whether it replaced one. An address starts at the beginning
// of tok or after a separator, and at each start the longest address wins.
// So "fe80::1" is one address, and a port stays: "10.0.0.1:53" becomes
// "[ip]:53", and "10.0.0.1:10.0.0.2" becomes "[ip]:[ip]".
func scrubToken(tok string) (string, bool) {
	var b strings.Builder
	last := 0
	for i := 0; i < len(tok); i++ {
		if i > 0 && !isAddrSep(tok[i-1]) {
			continue
		}
		n, repl, ok := longestAddr(tok[i:])
		if !ok {
			continue
		}
		b.WriteString(tok[last:i])
		b.WriteString(repl)
		last = i + n
		i = last - 1
	}
	if last == 0 {
		return tok, false
	}
	b.WriteString(tok[last:])
	return b.String(), true
}

// longestAddr returns the length of the longest address at the start of s
// that ends at the end of s or before a separator, and its replacement.
// Every address form holds a separator, so ends at or before the first one
// are not tried.
func longestAddr(s string) (n int, repl string, ok bool) {
	firstSep := strings.IndexAny(s, ".:-")
	if firstSep < 0 {
		return 0, "", false
	}
	for end := min(len(s), maxAddrLen); end > firstSep; end-- {
		if end < len(s) && !isAddrSep(s[end]) {
			continue
		}
		if r, ok := addrReplacement(s[:end]); ok {
			return end, r, true
		}
	}
	return 0, "", false
}

// addrReplacement returns what replaces t when t is an IP or MAC address.
// The checks before each parser skip candidates it would reject anyway:
// a failed parse allocates its error.
func addrReplacement(t string) (string, bool) {
	if strings.ContainsAny(t, ".:") {
		if _, err := netip.ParseAddr(t); err == nil {
			return "[ip]", true
		}
	}
	switch len(t) { // the lengths net.ParseMAC accepts
	case 14, 17, 19, 23, 49, 59:
		if _, err := net.ParseMAC(t); err == nil {
			return "[mac]", true
		}
	}
	return "", false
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
	// Marshal cannot fail: truncatedRecord has only string, bool and int fields.
	line := func() []byte { b, _ := json.Marshal(rec); return append(b, '\n') }
	b := line()
	for len(b) > maxBytes && len(rec.Msg) > 16 {
		rec.Msg = truncateUTF8(rec.Msg, len(rec.Msg)/2)
		b = line()
	}
	if len(b) > maxBytes {
		// Last resort: json.Marshal can grow a 64-byte field six times
		// (it writes '<' as \u003c), so keep only the fixed fields.
		rec.Msg, rec.Time, rec.Component, rec.BootID = "", "", "", ""
		b = line()
	}
	return b
}
