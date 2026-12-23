package dnsworker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// logQueue is how many lines wait for a slow reader.
const logQueue = 256

// lookup is the log line of one query, such as
//
//	{"time":"2026-12-23T10:02:03Z","vm":3,"kind":"dns","name":"example.com.","type":"A","verdict":"forward"}
type lookup struct {
	Time    time.Time `json:"time"`
	VM      int       `json:"vm"`
	Kind    string    `json:"kind"`
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Verdict verdict   `json:"verdict"`
}

// drops counts what the worker threw away since it started.
type drops struct {
	Queries     uint64 `json:"queries"`
	Connections uint64 `json:"connections"`
	LogLines    uint64 `json:"log_lines"`
}

// dropsLine is the log line that shows new drops, at most one per second.
type dropsLine struct {
	Time time.Time `json:"time"`
	VM   int       `json:"vm"`
	Kind string    `json:"kind"`
	drops
}

// trafficLog is the log of one VM's lookups. add never waits: when the reader
// is slow or gone, a line is lost and counted, and DNS keeps working.
type trafficLog struct {
	vm    int
	lines chan lookup

	queries, connections, lost atomic.Uint64
}

func newTrafficLog(vm int) *trafficLog {
	return &trafficLog{vm: vm, lines: make(chan lookup, logQueue)}
}

func (l *trafficLog) add(q query, v verdict) {
	line := lookup{Time: time.Now().UTC(), VM: l.vm, Kind: "dns", Verdict: v}
	if q.question != nil {
		line.Name = escapeName(q.question.Name)
		line.Type = typeName(q.question.Type)
	}
	select {
	case l.lines <- line:
	default:
		l.lost.Add(1)
	}
}

func (l *trafficLog) drops() drops {
	return drops{Queries: l.queries.Load(), Connections: l.connections.Load(), LogLines: l.lost.Load()}
}

// write sends the lines to w until ctx ends. It is the only part that waits
// for the reader. A write that fails loses its line and nothing else: the
// reader is feniced, and DNS must work while feniced is down (ADR 0013).
func (l *trafficLog) write(ctx context.Context, w io.Writer) {
	enc := json.NewEncoder(w)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var shown drops
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-l.lines:
			if enc.Encode(line) != nil {
				l.lost.Add(1)
			}
		case now := <-tick.C:
			d := l.drops()
			if d != shown && enc.Encode(dropsLine{Time: now.UTC(), VM: l.vm, Kind: "dns_drops", drops: d}) == nil {
				shown = d
			}
		}
	}
}

// escapeName writes every byte that is not a plain character as \DDD, its
// value in decimal (RFC 1035 section 5.1). The guest chooses the name, and
// Name.String would pass on bytes that a terminal obeys.
func escapeName(n dnsmessage.Name) string {
	var b strings.Builder
	for _, c := range n.Data[:n.Length] {
		if c <= ' ' || c >= 0x7f || c == '\\' {
			fmt.Fprintf(&b, `\%03d`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// typeName returns "A" for type 1, and "TYPE65280" for a type with no name
// here (RFC 3597 section 5).
func typeName(t dnsmessage.Type) string {
	if t == typeCAA {
		return "CAA"
	}
	if name, ok := strings.CutPrefix(t.String(), "Type"); ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}
