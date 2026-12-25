package zap

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// EnvDir names the environment variable with the ZAP directory.
const EnvDir = "VIGIL_ZAP_DIR"

// ErrMissing is returned when ZAP or a usable Java is not there.
var ErrMissing = errors.New("OWASP ZAP is not available")

// Install is a usable ZAP on this machine.
type Install struct {
	Dir  string // holds the ZAP jar
	Java string
}

// DefaultDir is where Fetch puts the pinned release unless told otherwise.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vigil", "zap"), nil
}

// Find looks for the pinned release in dir, else in $VIGIL_ZAP_DIR, else in
// DefaultDir, and for a Java that can run it. Errors wrap ErrMissing.
func Find(ctx context.Context, dir string) (Install, error) {
	if dir == "" {
		dir = os.Getenv(EnvDir)
	}
	if dir == "" {
		var err error
		if dir, err = DefaultDir(); err != nil {
			return Install{}, fmt.Errorf("%w: %v", ErrMissing, err)
		}
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return Install{}, fmt.Errorf("%w: %v", ErrMissing, err)
	}
	found := ""
	for _, d := range []string{dir, filepath.Join(dir, archiveRoot)} {
		if fi, err := os.Stat(filepath.Join(d, jarName)); err == nil && fi.Mode().IsRegular() {
			found = d
			break
		}
	}
	if found == "" {
		return Install{}, fmt.Errorf("%w: ZAP %s not found in %s (install it with `vigil tools install zap`)", ErrMissing, Version, dir)
	}
	java, err := findJava(ctx)
	if err != nil {
		return Install{}, err
	}
	return Install{Dir: found, Java: java}, nil
}

var javaVersion = regexp.MustCompile(`version "(\d+)(?:\.(\d+))?`)

func findJava(ctx context.Context) (string, error) {
	name := "java"
	if home := os.Getenv("JAVA_HOME"); home != "" {
		candidate := filepath.Join(home, "bin", "java")
		if runtime.GOOS == "windows" {
			candidate += ".exe"
		}
		if _, err := os.Stat(candidate); err == nil {
			name = candidate
		}
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%w: ZAP needs Java %d or later on PATH or in JAVA_HOME", ErrMissing, MinJava)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s -version: %v", ErrMissing, path, err)
	}
	if major := javaMajor(string(out)); major < MinJava {
		return "", fmt.Errorf("%w: ZAP needs Java %d or later, %s is version %d", ErrMissing, MinJava, path, major)
	}
	return path, nil
}

func javaMajor(output string) int {
	m := javaVersion.FindStringSubmatch(output)
	if m == nil {
		return 0
	}
	major, _ := strconv.Atoi(m[1])
	if major == 1 { // "1.8.0"
		major, _ = strconv.Atoi(m[2])
	}
	return major
}

// Fetch installs the pinned release into dir (DefaultDir when empty) and returns
// where it is. The archive is downloaded, or read from the local file from; in
// both cases it is used only if its SHA-256 is the pinned one.
func Fetch(ctx context.Context, dir, from string) (string, error) {
	return fetch(ctx, dir, from, archiveURL, archiveSHA256)
}

func fetch(ctx context.Context, dir, from, source, wantSum string) (string, error) {
	if dir == "" {
		var err error
		if dir, err = DefaultDir(); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(dir, ".install-") // same file system as the result
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)

	// Always hash the private copy that is unpacked.
	archive := filepath.Join(work, "zap.zip")
	in, err := open(ctx, from, source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, sum), io.LimitReader(in, archiveSize+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("fetch ZAP: %w", err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != wantSum {
		return "", fmt.Errorf("the ZAP archive has SHA-256 %s, want %s: not installed", got, wantSum)
	}

	tree := filepath.Join(work, "tree")
	if err := unzip(archive, tree); err != nil {
		return "", fmt.Errorf("unpack ZAP: %w", err)
	}
	final := filepath.Join(dir, archiveRoot)
	if err := os.RemoveAll(final); err != nil {
		return "", err
	}
	if err := os.Rename(filepath.Join(tree, archiveRoot), final); err != nil {
		return "", err
	}
	return final, nil
}

func open(ctx context.Context, from, source string) (io.ReadCloser, error) {
	if from != "" {
		return os.Open(from)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download ZAP: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("download ZAP: %s", resp.Status)
	}
	return resp.Body, nil
}

const maxUnpacked = 1 << 30

func unzip(archive, dest string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	left := int64(maxUnpacked)
	for _, f := range r.File {
		if !filepath.IsLocal(f.Name) || strings.Contains(f.Name, `\`) {
			return fmt.Errorf("unsafe path %q", f.Name)
		}
		target := filepath.Join(dest, f.Name)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if !f.Mode().IsRegular() {
			return fmt.Errorf("%q is not a regular file", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		n, err := extract(f, target, left)
		if err != nil {
			return err
		}
		left -= n
	}
	return nil
}

func extract(f *zip.File, target string, limit int64) (int64, error) {
	in, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644|f.Mode().Perm()&0o111)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = errors.New("the archive unpacks to too much data")
	}
	return n, err
}
