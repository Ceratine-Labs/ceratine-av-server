package sources

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
)

// mispLists are the warning lists that name files. The others name addresses,
// and EICAR's is left out on purpose: the test file must be found.
var mispLists = []string{"windows-binary-hashes", "ti-falsepositives", "nioc-filehash", "common-ioc-false-positive", "empty-hashes"}

func readMISP(ctx context.Context, f *Fetcher, h *Haul) error {
	const repo = "MISP/misp-warninglists"
	commit, err := f.head(ctx, repo)
	if err != nil {
		return err
	}
	h.Revision = commit
	err = f.raw(ctx, repo, commit, "README.md", func(r io.Reader) error {
		b, e := io.ReadAll(io.LimitReader(r, 1<<20))
		h.Licence = mispLicence(string(b))
		return e
	})
	if err != nil {
		return err
	}
	var all []byte
	for _, name := range mispLists {
		if err = f.raw(ctx, repo, commit, "lists/"+name+"/list.json", func(r io.Reader) (e error) {
			all, e = parseWarningList(r, all)
			return e
		}); err != nil {
			return err
		}
	}
	h.Good = SortHashes(all)
	return nil
}

// mispLicence is the README's own part on the licence: the repository has no
// licence file.
func mispLicence(readme string) string {
	_, text, ok := strings.Cut("\n"+readme, "\n# License\n")
	if !ok {
		return ""
	}
	text, _, _ = strings.Cut(text, "\n# ")
	return "# License\n" + text
}

// parseWarningList appends a list's SHA-256 values as raw bytes, one token at a
// time: the Windows list alone is 57 MB of text.
func parseWarningList(r io.Reader, out []byte) ([]byte, error) {
	unknown := errors.New("a warning list is not as we know it")
	d := json.NewDecoder(r)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, unknown
	}
	found := false
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, unknown
		}
		if key != "list" {
			var skip json.RawMessage
			if d.Decode(&skip) != nil {
				return nil, unknown
			}
			continue
		}
		if t, err := d.Token(); err != nil || t != json.Delim('[') {
			return nil, unknown
		}
		for d.More() {
			var v string
			if d.Decode(&v) != nil {
				return nil, unknown
			}
			if v = strings.ToLower(v); fingerprint.MatchString(v) {
				b, _ := hex.DecodeString(v)
				out = append(out, b...)
			}
		}
		if _, err := d.Token(); err != nil {
			return nil, unknown
		}
		found = true
	}
	if _, err := d.Token(); err != nil || !found {
		return nil, unknown
	}
	return out, nil
}

// SortHashes sorts raw 32-byte fingerprints in place and drops repeats.
func SortHashes(b []byte) []byte {
	sort.Sort(hashes(b))
	out := b[:0]
	for i := 0; i+32 <= len(b); i += 32 {
		if len(out) == 0 || !bytes.Equal(out[len(out)-32:], b[i:i+32]) {
			out = append(out, b[i:i+32]...)
		}
	}
	return out
}

type hashes []byte

func (h hashes) Len() int           { return len(h) / 32 }
func (h hashes) Less(i, j int) bool { return bytes.Compare(h[i*32:i*32+32], h[j*32:j*32+32]) < 0 }
func (h hashes) Swap(i, j int) {
	var t [32]byte
	copy(t[:], h[i*32:])
	copy(h[i*32:i*32+32], h[j*32:j*32+32])
	copy(h[j*32:j*32+32], t[:])
}
