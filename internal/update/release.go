package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// Repo is the GitHub repository releases are read from.
	Repo = "TyrusRC/vigil"

	apiBase          = "https://api.github.com"
	checksumsAsset   = "checksums.txt"
	maxBinaryBytes   = 256 << 20
	maxMetadataBytes = 1 << 20
	requestTimeout   = 5 * time.Minute
)

// allowedDownloadHosts are the only hosts a release asset may come from.
var allowedDownloadHosts = map[string]bool{
	"github.com":                            true,
	"objects.githubusercontent.com":         true,
	"release-assets.githubusercontent.com":  true,
	"github-releases.githubusercontent.com": true,
}

// Release is the part of a GitHub release the updater needs.
type Release struct {
	Tag    string  `json:"tag_name"`
	Assets []Asset `json:"assets"`
}

// Asset is one downloadable file of a release.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}

// AssetName is the release file for an OS and architecture,
// e.g. vigil-linux-amd64 or vigil-windows-amd64.exe.
func AssetName(goos, goarch string) string {
	name := fmt.Sprintf("vigil-%s-%s", goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// Client talks to GitHub. The zero value uses http.DefaultClient and the
// public API.
type Client struct {
	HTTP    *http.Client
	APIBase string
}

func (c Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: requestTimeout}
}

func (c Client) api() string {
	if c.APIBase != "" {
		return c.APIBase
	}
	return apiBase
}

// Latest returns the newest published release.
func (c Client) Latest(ctx context.Context) (*Release, error) {
	return c.release(ctx, "/repos/"+Repo+"/releases/latest")
}

func (c Client) release(ctx context.Context, path string) (*Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.api()+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("check for update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("no such release has been published")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("check for update: GitHub returned %s", resp.Status)
	}
	var rel Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("check for update: %w", err)
	}
	if rel.Tag == "" {
		return nil, errors.New("check for update: release has no tag")
	}
	return &rel, nil
}

// tagPattern is the only tag shape accepted from the user, so the value can
// be placed in an API path without escaping surprises.
var tagPattern = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)

// ByTag returns the release published under tag ("v1.2.3" or "1.2.3").
func (c Client) ByTag(ctx context.Context, tag string) (*Release, error) {
	if !tagPattern.MatchString(tag) {
		return nil, fmt.Errorf("invalid version %q (want something like v1.2.3)", tag)
	}
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	return c.release(ctx, "/repos/"+Repo+"/releases/tags/"+tag)
}

func (r *Release) asset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}

// checkDownloadURL rejects anything that is not an https GitHub asset URL, so
// a tampered API response cannot point the updater at an arbitrary host.
func checkDownloadURL(raw string, extraHosts ...string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("refusing download from %q: not an https URL", raw)
	}
	host := strings.ToLower(u.Hostname())
	if allowedDownloadHosts[host] {
		return nil
	}
	for _, h := range extraHosts {
		if host == h {
			return nil
		}
	}
	return fmt.Errorf("refusing download from untrusted host %q", host)
}

func (c Client) fetch(ctx context.Context, rawURL string, limit int64, allowHosts []string) ([]byte, error) {
	if err := checkDownloadURL(rawURL, allowHosts...); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", rawURL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download %s: larger than %d bytes", rawURL, limit)
	}
	return data, nil
}

// expectedChecksum finds name's sha256 in a "sha256sum"-format listing.
func expectedChecksum(listing []byte, name string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(string(listing)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum listed for %s", name)
}

// Download fetches the binary for this platform from rel and verifies it
// against the release's checksums.txt. An unverifiable download is an error.
func (c Client) Download(ctx context.Context, rel *Release) ([]byte, error) {
	return c.download(ctx, rel, runtime.GOOS, runtime.GOARCH, nil)
}

func (c Client) download(ctx context.Context, rel *Release, goos, goarch string, allowHosts []string) ([]byte, error) {
	name := AssetName(goos, goarch)
	bin, ok := rel.asset(name)
	if !ok {
		return nil, fmt.Errorf("release %s has no build for %s/%s", rel.Tag, goos, goarch)
	}
	sums, ok := rel.asset(checksumsAsset)
	if !ok {
		return nil, fmt.Errorf("release %s has no %s; refusing an unverified update", rel.Tag, checksumsAsset)
	}
	sig, ok := rel.asset(checksumsSigAsset)
	if !ok {
		return nil, fmt.Errorf("release %s has no %s; refusing an unverified update", rel.Tag, checksumsSigAsset)
	}
	listing, err := c.fetch(ctx, sums.URL, maxMetadataBytes, allowHosts)
	if err != nil {
		return nil, err
	}
	sigData, err := c.fetch(ctx, sig.URL, maxMetadataBytes, allowHosts)
	if err != nil {
		return nil, err
	}
	// Verify the signature before trusting anything checksums.txt says: a
	// checksum match alone only proves the binary matches that file, not that
	// the file itself is genuine.
	if err := verifyChecksumsSignature(listing, sigData); err != nil {
		return nil, err
	}
	want, err := expectedChecksum(listing, name)
	if err != nil {
		return nil, err
	}
	data, err := c.fetch(ctx, bin.URL, maxBinaryBytes, allowHosts)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, fmt.Errorf("checksum mismatch for %s: got %s, want %s", name, got, want)
	}
	return data, nil
}

// Replace swaps the file at exePath for data. The new file is written beside
// the old one and renamed over it, so a failure leaves the old binary intact.
// On Windows a running .exe cannot be overwritten but can be renamed, so the
// old file is moved aside first.
func Replace(exePath string, data []byte) error {
	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".vigil-update-*")
	if err != nil {
		return fmt.Errorf("cannot write to %s (try running with sudo): %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		old := exePath + ".old"
		_ = os.Remove(old)
		if err := os.Rename(exePath, old); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, exePath); err != nil {
			_ = os.Rename(old, exePath)
			return err
		}
		return nil
	}
	return os.Rename(tmpPath, exePath)
}
