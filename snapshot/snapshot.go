// Package snapshot captures regular files through locally approved root handles.
package snapshot

import (
	"bytes"
	"context"
	"errors"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"io"
	"os"
	"time"
)

// Read verifies identity and metadata before/after a bounded read. The caller
// owns the returned bytes. The file descriptor is never supplied to the worker.
func Read(ctx context.Context, root, name string) ([]byte, error) {
	return ReadLimit(ctx, root, name, engine.MaxFileBytes)
}

// ReadLimit lowers the single-file ceiling before allocation or reading.
func ReadLimit(ctx context.Context, root, name string, maximum int) ([]byte, error) {
	if maximum < 0 || maximum > engine.MaxFileBytes {
		return nil, errors.New("invalid snapshot limit")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return capture(ctx, func() ([]byte, error) { return readLimit(ctx, root, name, maximum, nil) })
}
func read(ctx context.Context, root, name string, afterRead func()) ([]byte, error) {
	return readLimit(ctx, root, name, engine.MaxFileBytes, afterRead)
}
func readLimit(ctx context.Context, root, name string, maximum int, afterRead func()) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := openFile(root, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() > int64(maximum) || before.Size() < 0 {
		return nil, errors.New("snapshot requires a regular file within the configured byte limit")
	}
	data := make([]byte, int(before.Size()))
	for offset := 0; offset < len(data); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(offset+64<<10, len(data))
		if _, err := io.ReadFull(file, data[offset:end]); err != nil {
			return nil, errors.New("snapshot read failed or file changed")
		}
		offset = end
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, errors.New("file grew during snapshot")
	}
	if afterRead != nil {
		afterRead()
	}
	// A second bounded pass catches content changes even when filesystem
	// timestamp resolution is coarse or a writer restores the modification time.
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var buffer [64 << 10]byte
	for offset := 0; offset < len(data); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(offset+len(buffer), len(data))
		if _, err := io.ReadFull(file, buffer[:end-offset]); err != nil || !bytes.Equal(buffer[:end-offset], data[offset:end]) {
			return nil, errors.New("file changed during snapshot verification")
		}
		offset = end
	}
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, errors.New("file grew during verification")
	}
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	// Reopen through no-follow handles to detect a replaced or renamed path too.
	current, err := openFile(root, name)
	if err != nil {
		return nil, errors.New("snapshot path changed")
	}
	defer current.Close()
	pathInfo, err := current.Stat()
	if err != nil {
		return nil, err
	}
	if !stable(before, after) || !stable(before, pathInfo) {
		return nil, errors.New("file changed during snapshot")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}
func stable(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && sameChangeTime(a, b)
}

// A stalled kernel read must not hold the scan's deadline hostage. A single
// collector slot stays occupied until that operation returns: cancellation
// cannot spawn an unbounded succession of blocked reads or retain more buffers.
var collector = make(chan struct{}, 1)

func capture(ctx context.Context, read func() ([]byte, error)) ([]byte, error) {
	return collect(ctx, read)
}
func collect[T any](ctx context.Context, read func() (T, error)) (T, error) {
	var zero T
	select {
	case collector <- struct{}{}:
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	type result struct {
		data T
		err  error
	}
	done := make(chan result, 1)
	go func() { defer func() { <-collector }(); data, err := read(); done <- result{data, err} }()
	select {
	case result := <-done:
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		return result.data, result.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}
