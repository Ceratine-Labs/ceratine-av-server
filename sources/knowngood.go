package sources

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
)

// KnownGood answers one question: is this a file we know is fine? The warning
// lists and our own short list stand behind it today. NIST's NSRL, 72 million
// files, is meant to stand behind it later as one more HashFile.
type KnownGood interface {
	Has(sha256 [32]byte) (who string, ok bool, err error)
}

// HashFile is a sorted run of raw 32-byte fingerprints, on disk or in memory,
// looked up by halving: 27 reads find one among 72 million.
type HashFile struct {
	Who   string
	Size  int64
	Bytes io.ReaderAt
}

// OpenHashFile opens a sorted file of raw fingerprints.
func OpenHashFile(who, path string) (*HashFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || info.Size()%32 != 0 {
		f.Close()
		return nil, errors.New("not a file of raw SHA-256 fingerprints")
	}
	return &HashFile{who, info.Size(), f}, nil
}

// InMemory is a HashFile over bytes that SortHashes returned.
func InMemory(who string, sorted []byte) *HashFile {
	return &HashFile{who, int64(len(sorted)), bytes.NewReader(sorted)}
}

func (f *HashFile) Has(want [32]byte) (string, bool, error) {
	var at [32]byte
	low, high := int64(0), f.Size/32
	for low < high {
		mid := (low + high) / 2
		if _, err := f.Bytes.ReadAt(at[:], mid*32); err != nil {
			return "", false, err
		}
		switch bytes.Compare(at[:], want[:]) {
		case 0:
			return f.Who, true, nil
		case -1:
			low = mid + 1
		default:
			high = mid
		}
	}
	return "", false, nil
}

// Several asks each in turn.
type Several []KnownGood

func (s Several) Has(want [32]byte) (string, bool, error) {
	for _, k := range s {
		if who, ok, err := k.Has(want); ok || err != nil {
			return who, ok, err
		}
	}
	return "", false, nil
}

//go:embed known-good.txt
var ownGood string

// OwnGood is our own short list. GoodFile is what it says of one file.
var OwnGood = sync.OnceValue(func() *HashFile {
	var all []byte
	for h := range ownGoodFiles() {
		b, _ := hex.DecodeString(h)
		all = append(all, b...)
	}
	return InMemory("Ceratine", SortHashes(all))
})

// GoodFile is one line of our own list.
type GoodFile struct{ SHA256, Name, Why string }

var ownGoodFiles = sync.OnceValue(func() map[string]GoodFile {
	out := map[string]GoodFile{}
	for _, line := range strings.Split(ownGood, "\n") {
		part := strings.SplitN(line, "  ", 3)
		if strings.HasPrefix(line, "#") || len(part) != 3 || !fingerprint.MatchString(part[0]) {
			continue
		}
		out[part[0]] = GoodFile{part[0], part[1], part[2]}
	}
	return out
})

// OwnGoodFile finds a fingerprint on our own list.
func OwnGoodFile(sha256 string) (GoodFile, bool) { g, ok := ownGoodFiles()[sha256]; return g, ok }

// OwnGoodFiles is our own list by name.
func OwnGoodFiles() []GoodFile {
	var out []GoodFile
	for _, g := range ownGoodFiles() {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].SHA256 < out[j].Name+out[j].SHA256 })
	return out
}
