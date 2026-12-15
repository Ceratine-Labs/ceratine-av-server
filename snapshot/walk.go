package snapshot

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

const MaxEntries = 20000
const MaxDepth = 64

// Walk enumerates only an explicitly supplied root. Every directory is opened
// through no-follow handles. The visitor receives coverage gaps as errors and
// may stop by returning its own error. Files are snapshotted separately.
func Walk(ctx context.Context, root string, visit func(string, error) error) error {
	return walk(ctx, root, MaxEntries, MaxDepth, visit)
}
func walk(ctx context.Context, root string, maximumEntries, maximumDepth int, visit func(string, error) error) error {
	type directory struct {
		name  string
		depth int
	}
	pending := []directory{{".", 0}}
	entries := 0
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		batch, err := readDirectory(ctx, root, dir.name, maximumEntries-entries+1)
		if err != nil {
			if err = visit(dir.name, err); err != nil {
				return err
			}
			continue
		}
		for _, entry := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			entries++
			if entries > maximumEntries {
				return errors.New("directory entry limit")
			}
			path := filepath.Join(dir.name, entry.Name())
			if entry.IsDir() {
				if dir.depth >= maximumDepth {
					if err := visit(path, errors.New("directory depth limit")); err != nil {
						return err
					}
					continue
				}
				pending = append(pending, directory{path, dir.depth + 1})
				continue
			}
			var gap error
			if !entry.Type().IsRegular() {
				gap = errors.New("non-regular entry skipped")
			}
			if err := visit(path, gap); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}
func readDirectory(ctx context.Context, root, name string, maximum int) ([]os.DirEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return collect(ctx, func() ([]os.DirEntry, error) {
		handle, err := openFile(root, name)
		if err != nil {
			return nil, err
		}
		defer handle.Close()
		entries := []os.DirEntry{}
		for len(entries) < maximum {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			batch, err := handle.ReadDir(min(128, maximum-len(entries)))
			entries = append(entries, batch...)
			if err == io.EOF {
				return entries, nil
			}
			if err != nil {
				return nil, err
			}
		}
		return entries, nil
	})
}
