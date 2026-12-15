package central

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

type Config struct {
	Publisher   *PublisherConfig `json:"publisher,omitempty"`
	Listen      string           `json:"listen"`
	BaseURL     string           `json:"base_url"`
	DatabaseURL string           `json:"database_url"`
	Issuer      string           `json:"issuer"`
	ClientID    string           `json:"client_id"`
	KeyPath     string           `json:"key_path"`
	// BackupStamp is the file backup-offsite.sh writes the time of its last
	// success in. With it set, the home page warns when that is over a day old.
	BackupStamp string `json:"backup_stamp,omitempty"`
	// WorkerPath belonged to the rule format's site. It is still accepted, so an
	// older configuration file keeps working, and nothing here uses it.
	WorkerPath string `json:"worker_path,omitempty"`
}

func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := privateFile(path, 32768)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return c, errors.New("invalid configuration JSON")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return c, errors.New("extra configuration content")
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:9005"
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || port == "" || !loopback(host) {
		return c, errors.New("listen must bind a loopback IP")
	}
	if !validOrigin(c.BaseURL) || !validOrigin(c.Issuer) || c.ClientID == "" || len(c.ClientID) > 128 || c.DatabaseURL == "" || !filepath.IsAbs(c.KeyPath) {
		return c, errors.New("base_url, issuer, client_id, database_url and an absolute key_path are required")
	}
	return c, nil
}
func loopback(host string) bool { ip := net.ParseIP(host); return ip != nil && ip.IsLoopback() }
func validOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname()))
}
func privateFile(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() > limit {
		return nil, errors.New("private file must be regular, mode 0600 and within its size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !os.SameFile(fi, now) {
		return nil, errors.New("private file changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("private file too large")
	}
	return b, err
}
func LoadKey(path string) (jose.JSONWebKey, error) {
	b, err := privateFile(path, 16384)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return jose.JSONWebKey{}, errors.New("PKCS8 private key required")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return jose.JSONWebKey{}, errors.New("P-256 key required")
	}
	jwk := jose.JSONWebKey{Key: ec, Algorithm: "ES256", Use: "sig"}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return jwk, err
	}
	jwk.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	return jwk, nil
}
func GenerateKey(path string) (jose.JSONWebKeySet, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: b}); err != nil {
		f.Close()
		return jose.JSONWebKeySet{}, err
	}
	if err = f.Close(); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	jwk, err := LoadKey(path)
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk.Public()}}, err
}
