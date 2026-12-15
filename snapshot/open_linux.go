//go:build linux

package snapshot

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func openFile(root, name string) (*os.File, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !filepath.IsLocal(name) || filepath.Clean(name) != name {
		return nil, errors.New("absolute clean root and local clean relative path required")
	}
	parts := append(strings.Split(strings.TrimPrefix(root, "/"), "/"), strings.Split(name, "/")...)
	current, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= syscall.O_DIRECTORY
		}
		fd, err := syscall.Openat(int(current.Fd()), part, flags, 0)
		current.Close()
		if err != nil {
			return nil, err
		}
		current = os.NewFile(uintptr(fd), part)
	}
	return current, nil
}
func sameChangeTime(a, b os.FileInfo) bool {
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Ctim == y.Ctim
}
