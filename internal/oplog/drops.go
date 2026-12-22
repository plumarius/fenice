package oplog

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

// droppedMsg is the msg of the record that reports lost records.
const droppedMsg = "log records dropped"

// ReportDrops returns h with one addition: after a record is written, when
// dropped reports more failed writes than the last report counted, it
// writes one WARN record with msg droppedMsg and "n", the number of records
// lost since that report. So a long outage gives one record, not one per
// lost record, and the writer, such as RingFile, deals only in bytes.
//
// dropped is the writer's running count of failed writes, such as
// RingFile.Dropped. The report goes through h itself, so it carries the
// attributes h was built with, such as component and boot_id. Handlers made
// with WithAttrs or WithGroup share the count and still write the report
// through h, outside any group.
func ReportDrops(h slog.Handler, dropped func() int64) slog.Handler {
	return dropReporter{Handler: h, base: h, dropped: dropped, reported: new(atomic.Int64)}
}

type dropReporter struct {
	slog.Handler
	base     slog.Handler
	dropped  func() int64
	reported *atomic.Int64
}

func (h dropReporter) Handle(ctx context.Context, r slog.Record) error {
	if err := h.Handler.Handle(ctx, r); err != nil {
		return err
	}
	// The write just worked, so the writer takes records again.
	prev := h.reported.Load()
	n := h.dropped() - prev
	if n <= 0 || !h.base.Enabled(ctx, slog.LevelWarn) || !h.reported.CompareAndSwap(prev, prev+n) {
		return nil
	}
	rec := slog.NewRecord(time.Now(), slog.LevelWarn, droppedMsg, 0)
	rec.AddAttrs(slog.Int64("n", n))
	if err := h.base.Handle(ctx, rec); err != nil {
		// The report is lost too: give its n back, so the next report
		// counts these records along with the lost report itself.
		h.reported.Add(-n)
	}
	return nil
}

func (h dropReporter) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(attrs)
	return h
}

func (h dropReporter) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	return h
}
