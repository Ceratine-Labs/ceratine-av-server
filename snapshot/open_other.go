//go:build !linux

package snapshot

import (
	"errors"
	"os"
)

func openFile(string, string) (*os.File, error) {
	return nil, errors.New("native safe snapshot reader unavailable on this platform")
}
func sameChangeTime(os.FileInfo, os.FileInfo) bool { return false }
