//go:build linux

package snapshot

import (
	"context"
	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func TestSnapshotBoundaries(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "file")
	put(t, path, []byte("original"))
	if data, err := Read(context.Background(), root, "file"); err != nil || string(data) != "original" {
		t.Fatal(string(data), err)
	}
	for _, name := range []string{"../file", "/file", "./file", "missing", "."} {
		if _, err := Read(context.Background(), root, name); err == nil {
			t.Fatal("accepted", name)
		}
	}
	if err := os.Symlink(path, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(context.Background(), root, "link"); err == nil {
		t.Fatal("followed link")
	}
	linkRoot := filepath.Join(t.TempDir(), "linked-root")
	if err := os.Symlink(root, linkRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(context.Background(), linkRoot, "file"); err == nil {
		t.Fatal("followed root link")
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(root, "dir", "child"), []byte("x"))
	if err := os.Symlink(filepath.Join(root, "dir"), filepath.Join(root, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(context.Background(), root, "dirlink/child"); err == nil {
		t.Fatal("followed directory link")
	}
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(context.Background(), root, "fifo"); err == nil {
		t.Fatal("accepted FIFO")
	}
	big, err := os.Create(filepath.Join(root, "large"))
	if err != nil {
		t.Fatal(err)
	}
	if err = big.Truncate(engine.MaxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	big.Close()
	if _, err := Read(context.Background(), root, "large"); err == nil {
		t.Fatal("accepted oversized file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, root, "file"); err == nil {
		t.Fatal("ignored cancellation")
	}
}
func TestUnstableSnapshots(t *testing.T) {
	for _, change := range []string{"overwrite", "replace", "symlink"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "file")
			put(t, path, []byte("before"))
			before, _ := os.Stat(path)
			_, err := read(context.Background(), root, "file", func() {
				switch change {
				case "overwrite":
					put(t, path, []byte("after!"))
					if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
						t.Fatal(err)
					}
				case "replace":
					put(t, filepath.Join(root, "replacement"), []byte("before"))
					if err := os.Rename(filepath.Join(root, "replacement"), path); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("other", path); err != nil {
						t.Fatal(err)
					}
				}
			})
			if err == nil {
				t.Fatal("unstable snapshot accepted")
			}
		})
	}
}
func TestWalkDoesNotFollowLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	put(t, filepath.Join(root, "file"), []byte("safe"))
	put(t, filepath.Join(outside, "secret"), []byte("outside"))
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	gaps := 0
	if err := Walk(context.Background(), root, func(path string, err error) error {
		seen[path] = true
		if err != nil {
			gaps++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !seen["file"] || !seen["link"] || seen["link/secret"] || gaps != 1 {
		t.Fatal(seen, gaps)
	}
}

func TestWalkBounds(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		put(t, filepath.Join(root, name), []byte("x"))
	}
	count := 0
	if err := walk(context.Background(), root, 2, MaxDepth, func(string, error) error { count++; return nil }); err == nil || count != 2 {
		t.Fatal("entry cap", count, err)
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	gaps := 0
	if err := walk(context.Background(), root, MaxEntries, 0, func(path string, err error) error {
		if err != nil {
			gaps++
		}
		return nil
	}); err != nil || gaps != 1 {
		t.Fatal("depth cap", gaps, err)
	}
	if _, err := ReadLimit(context.Background(), root, "a", 0); err == nil {
		t.Fatal("read beyond remaining snapshot budget")
	}
}

func TestStalledCollectorIsBounded(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	returned := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_, err := capture(ctx, func() ([]byte, error) { close(started); <-release; return []byte("late"), nil })
		returned <- err
	}()
	<-started
	cancel()
	select {
	case err := <-returned:
		if err == nil {
			t.Fatal("accepted cancelled read")
		}
	case <-time.After(time.Second):
		t.Fatal("read ignored cancellation")
	}
	second, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	_, err := capture(second, func() ([]byte, error) { t.Error("started a second stalled collector"); return nil, nil })
	if err == nil {
		t.Fatal("collector gate bypassed")
	}
	close(release)
	final, stopFinal := context.WithTimeout(context.Background(), time.Second)
	defer stopFinal()
	data, err := capture(final, func() ([]byte, error) { return []byte("resumed"), nil })
	if err != nil || string(data) != "resumed" {
		t.Fatal("collector did not recover", err)
	}
}
