package oplog

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// RingFile is a bounded, two-segment rotating NDJSON file (<path> and
// <path>.1). Total disk/tmpfs usage stays at or below 2 * maxSegmentBytes.
// Writes are serialized with a mutex and never panic; write errors increment
// Dropped so PID 1 never blocks or crashes on a logging failure.
type RingFile struct {
	path            string
	maxSegmentBytes int64

	mu      sync.Mutex
	file    *os.File
	size    int64
	dropped atomic.Int64
}

// OpenRingFile opens or creates a two-segment rotating file at path.
// maxSegmentBytes defaults to DefaultRingSegmentBytes when <= 0.
func OpenRingFile(path string, maxSegmentBytes int64) (*RingFile, error) {
	if maxSegmentBytes <= 0 {
		maxSegmentBytes = DefaultRingSegmentBytes
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open ring file: %w", err)
	}
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	return &RingFile{
		path:            path,
		maxSegmentBytes: maxSegmentBytes,
		file:            f,
		size:            size,
	}, nil
}

// Write appends one record to the active segment, rotating <path> to <path>.1
// before exceeding maxSegmentBytes.
func (r *RingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.file == nil {
		r.dropped.Add(1)
		return 0, errors.New("oplog: ring file closed")
	}
	if r.size > 0 && r.size+int64(len(p)) > r.maxSegmentBytes {
		if err := r.rotateLocked(); err != nil {
			r.dropped.Add(1)
			return 0, err
		}
	}
	n, err := r.file.Write(p)
	r.size += int64(n)
	if err != nil {
		r.dropped.Add(1)
		return n, err
	}
	return n, nil
}

func (r *RingFile) rotateLocked() error {
	if err := r.file.Close(); err != nil {
		r.file = nil
		return err
	}
	r.file = nil
	if err := os.Rename(r.path, r.path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	r.file = f
	r.size = 0
	return nil
}

// Dropped returns the number of writes that failed.
func (r *RingFile) Dropped() int64 { return r.dropped.Load() }

// Close closes the active segment.
func (r *RingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}

// ReadRingLines reads complete newline-terminated lines from <path>.1 then
// <path> in chronological order. Any incomplete trailing fragment without a
// trailing '\n' is skipped, so a concurrent reader (such as feniced reading
// tmpfs while fenice-init appends across a page boundary) never sees a partial
// JSON record.
func ReadRingLines(path string) ([][]byte, error) {
	var out [][]byte
	for _, p := range []string{path + ".1", path} {
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, completeLines(data)...)
	}
	return out, nil
}

func completeLines(data []byte) [][]byte {
	var lines [][]byte
	for len(data) > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			// Skip incomplete trailing fragment lacking '\n'.
			break
		}
		line := bytes.Clone(data[:idx])
		if len(line) > 0 {
			lines = append(lines, line)
		}
		data = data[idx+1:]
	}
	return lines
}

// AtomicWriteFile writes data to a sibling temp file and renames it onto path.
// On tmpfs this replaces the file atomically for concurrent readers.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
