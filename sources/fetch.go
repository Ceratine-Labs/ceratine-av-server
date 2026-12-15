package sources

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

// Limits on one source: what it may send, how long it may take.
const (
	maxSource    = 160 << 20
	maxText      = 8 << 20
	maxAllText   = 96 << 20
	maxFiles     = 50000
	fetchTimeout = 10 * time.Minute
)

// hosts are the only ones a refresh ever talks to.
var hosts = map[string]bool{
	"lolrmm.io": true, "www.loldrivers.io": true,
	"github.com": true, "codeload.github.com": true, "raw.githubusercontent.com": true,
}

// Fetcher downloads for one refresh. It follows no redirect, talks TLS 1.2 or
// later to the pinned hosts only, and stops at the limits. What it reads stays in
// memory: nothing downloaded is ever written to a disk.
type Fetcher struct {
	client *http.Client
	read   int64
}

// NewFetcher returns a fetcher for one refresh. A nil transport is the real one.
func NewFetcher(transport http.RoundTripper) *Fetcher {
	if transport == nil {
		transport = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 60 * time.Second,
			ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
		}
	}
	return &Fetcher{client: &http.Client{
		Transport: transport, Timeout: fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("it redirected us") },
	}}
}

// Read is how many bytes the fetcher took in.
func (f *Fetcher) Read() int64 { return f.read }

// counted stops a body at the source's limit and remembers whether the whole of
// it arrived.
type counted struct {
	f   *Fetcher
	src io.Reader
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.src.Read(b)
	c.f.read += int64(n)
	if c.f.read > maxSource {
		return n, errors.New("it is larger than we accept")
	}
	return n, err
}

// get hands the body to use, then makes sure it was whole: use must leave
// nothing behind, and a connection cut short is an error.
func (f *Fetcher) get(ctx context.Context, raw string, use func(io.Reader) error) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !hosts[u.Host] || u.User != nil {
		return errors.New("not a host we fetch from")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ceratine-threat-database")
	resp, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("no answer from %s: %w", u.Host, plain(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("answer %d from %s", resp.StatusCode, u.Host)
	}
	body := &counted{f, resp.Body}
	if err = use(body); err != nil {
		return err
	}
	if _, err = io.Copy(io.Discard, body); err != nil {
		return fmt.Errorf("it did not arrive whole: %w", err)
	}
	return nil
}

// plain drops the address an http error repeats.
func plain(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

// text fetches one small file.
func (f *Fetcher) text(ctx context.Context, raw string, max int64) ([]byte, error) {
	var b []byte
	err := f.get(ctx, raw, func(r io.Reader) (e error) {
		b, e = io.ReadAll(io.LimitReader(r, max+1))
		if e == nil && int64(len(b)) > max {
			e = errors.New("a file is larger than we accept")
		}
		return e
	})
	return b, err
}

var headLine = regexp.MustCompile(`([0-9a-f]{40}) HEAD\x00`)

// head asks a GitHub repository for its newest commit, by the protocol git
// itself uses: the web API allows 60 calls an hour and this has no such limit.
func (f *Fetcher) head(ctx context.Context, repo string) (string, error) {
	var commit string
	err := f.get(ctx, "https://github.com/"+repo+"/info/refs?service=git-upload-pack", func(r io.Reader) error {
		b, err := io.ReadAll(io.LimitReader(r, 4<<20))
		if err != nil {
			return err
		}
		m := headLine.FindSubmatch(b)
		if m == nil {
			return errors.New("the repository names no newest version")
		}
		commit = string(m[1])
		return nil
	})
	return commit, err
}

// raw fetches one file of a repository at a commit.
func (f *Fetcher) raw(ctx context.Context, repo, commit, file string, use func(io.Reader) error) error {
	return f.get(ctx, "https://raw.githubusercontent.com/"+repo+"/"+commit+"/"+file, use)
}

// textFiles are the only ones taken out of an archive. Programs, pictures and
// documents in it are skipped unread.
var textFiles = regexp.MustCompile(`(?i)(^|/)(licen[cs]e(\.txt|\.md)?|[^/]+\.(txt|csv|json|md|adoc|yar|yara|sha1|sha256))$`)

// repo downloads a repository at its newest commit and returns its text files,
// by path, without the archive's own top folder.
func (f *Fetcher) repo(ctx context.Context, name string) (commit string, files map[string][]byte, err error) {
	if commit, err = f.head(ctx, name); err != nil {
		return "", nil, err
	}
	err = f.get(ctx, "https://codeload.github.com/"+name+"/tar.gz/"+commit, func(r io.Reader) (e error) {
		files, e = untar(r)
		return e
	})
	return commit, files, err
}

func untar(r io.Reader) (map[string][]byte, error) {
	z, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return nil, errors.New("it is no archive")
	}
	files := map[string][]byte{}
	total, count := int64(0), 0
	for t := tar.NewReader(io.LimitReader(z, 1<<30)); ; {
		h, err := t.Next()
		if err == io.EOF {
			// The gzip's own checksum comes after the last file.
			if _, err = io.Copy(io.Discard, z); err != nil {
				return nil, errors.New("the archive is damaged")
			}
			return files, nil
		}
		if err != nil {
			return nil, errors.New("the archive is damaged")
		}
		if count++; count > maxFiles {
			return nil, errors.New("the archive holds more files than we accept")
		}
		_, name, ok := strings.Cut(path.Clean(h.Name), "/")
		if !ok || h.Typeflag != tar.TypeReg || !textFiles.MatchString(name) || h.Size > maxText {
			continue
		}
		if total += h.Size; total > maxAllText {
			return nil, errors.New("the archive holds more text than we accept")
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return nil, errors.New("the archive is damaged")
		}
		files[name] = b
	}
}
