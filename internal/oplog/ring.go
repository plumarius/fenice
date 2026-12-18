package oplog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// RingFile is a bounded, two-segment rotating NDJSON file (<path> and
// <path>.1). Total disk/tmpfs usage stays at or below 2 * maxSegmentBytes.
// Writes are serialized with a mutex and never panic; write errors increment
// Dropped, roll back any short write, and recover automatically on subsequent
// writes after transient failures such as ENOSPC.
type RingFile struct {
	path            string
	maxSegmentBytes int64

	mu      sync.Mutex
	file    *os.File
	size    int64
	closed  bool
	dropped atomic.Int64
}

// OpenRingFile opens or creates a two-segment rotating file at path.
// maxSegmentBytes defaults to DefaultRingSegmentBytes when <= 0.
func OpenRingFile(path string, maxSegmentBytes int64) (*RingFile, error) {
	if maxSegmentBytes <= 0 {
		maxSegmentBytes = DefaultRingSegmentBytes
	}
	r := &RingFile{
		path:            path,
		maxSegmentBytes: maxSegmentBytes,
	}
	if err := r.openActiveLocked(false); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *RingFile) openActiveLocked(trunc bool) error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0o750); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if trunc {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(r.path, flags, 0o640)
	if err != nil {
		return fmt.Errorf("open ring file: %w", err)
	}
	var size int64
	if !trunc {
		if info, err := f.Stat(); err == nil {
			size = info.Size()
		}
	}
	r.file = f
	r.size = size
	return nil
}

// Write appends one record to the active segment, rotating <path> to <path>.1
// before exceeding maxSegmentBytes. Short writes are truncated back to the
// prior file size so a partial record never glues onto the next line.
func (r *RingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		r.dropped.Add(1)
		return 0, errors.New("oplog: ring file closed")
	}
	if r.file == nil {
		if err := r.openActiveLocked(false); err != nil {
			r.dropped.Add(1)
			return 0, err
		}
	}
	if r.size > 0 && r.size+int64(len(p)) > r.maxSegmentBytes {
		if err := r.rotateLocked(); err != nil {
			r.dropped.Add(1)
			return 0, err
		}
	}
	oldSize := r.size
	n, err := r.file.Write(p)
	if err != nil || n != len(p) {
		if n > 0 {
			// Roll back the partial fragment so the next append starts cleanly.
			// Truncating shrinks the file, and a tailer (Vector, Fluent Bit)
			// then reads it again from the start. This happens only after
			// ENOSPC on tmpfs, and a repeated record is better than a broken
			// one.
			if truncErr := r.file.Truncate(oldSize); truncErr == nil {
				r.size = oldSize
			} else if info, statErr := r.file.Stat(); statErr == nil {
				r.size = info.Size()
			}
		}
		r.dropped.Add(1)
		if err == nil {
			err = io.ErrShortWrite
		}
		return 0, err
	}
	r.size += int64(n)
	return n, nil
}

func (r *RingFile) rotateLocked() error {
	err := r.file.Close()
	r.file = nil
	if err == nil {
		if err = os.Rename(r.path, r.path+".1"); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err == nil {
		err = r.openActiveLocked(true)
	}
	if err != nil {
		// Reopen the existing segment in append mode so logging survives a
		// failed rotation (e.g. transient ENOSPC or rename failure).
		_ = r.openActiveLocked(false)
	}
	return err
}

// Dropped returns the number of writes that failed.
func (r *RingFile) Dropped() int64 { return r.dropped.Load() }

// Close closes the active segment permanently.
func (r *RingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}

// ReadRingLines reads complete, valid-JSON newline-terminated lines from
// <path>.1 then <path> in chronological order.
//
// Any incomplete trailing fragment without '\n' or line that is not valid JSON
// is skipped. If a concurrent writer rotates segments between reading <path>.1
// and <path>, ReadRingLines detects the inode change and retries up to 3 times
// (best-effort if rotations happen continuously).
func ReadRingLines(path string) ([][]byte, error) {
	const maxAttempts = 3
	rotPath := path + ".1"

	var out [][]byte
	for range maxAttempts {
		activeBefore, err := statOptional(path)
		if err != nil {
			return nil, err
		}
		rotBefore, err := statOptional(rotPath)
		if err != nil {
			return nil, err
		}

		out = nil
		for _, p := range []string{rotPath, path} {
			data, err := os.ReadFile(p)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, completeValidJSONLines(data)...)
		}

		activeAfter, err := statOptional(path)
		if err != nil {
			return nil, err
		}
		rotAfter, err := statOptional(rotPath)
		if err != nil {
			return nil, err
		}
		if sameFileOrMissing(activeBefore, activeAfter) && sameFileOrMissing(rotBefore, rotAfter) {
			return out, nil
		}
	}
	return out, nil
}

func statOptional(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return info, err
}

func sameFileOrMissing(a, b os.FileInfo) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return os.SameFile(a, b)
}

func completeValidJSONLines(data []byte) [][]byte {
	var lines [][]byte
	for len(data) > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			// Skip incomplete trailing fragment lacking '\n'.
			break
		}
		// data is a fresh os.ReadFile buffer, so lines can share it.
		line := data[:idx:idx]
		if len(line) > 0 && json.Valid(line) {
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
