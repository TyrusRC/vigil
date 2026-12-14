package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Sessions are encrypted at rest (see seal.go) in addition to the 0600 file mode.

// Saved is a login session kept on disk so a later scan (or another tool) can
// reuse it instead of logging in again. It holds the captured cookies and
// headers only, never the password: re-authentication still needs the login
// flags.
type Saved struct {
	Name     string            `json:"name"`
	Host     string            `json:"host"` // host[:port] the session belongs to
	Cookies  string            `json:"cookies,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	SavedAt  time.Time         `json:"saved_at"`
	LoginURL string            `json:"login_url,omitempty"`
}

// ErrHostMismatch means a saved session belongs to a different host than the
// scan target. Loading it anyway would send one site's credentials to another.
var ErrHostMismatch = errors.New("saved session belongs to a different host")

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Store keeps saved sessions as one private file per name in a directory.
type Store struct{ dir string }

// NewStore returns a store rooted at dir (created on first save, mode 0700).
func NewStore(dir string) *Store { return &Store{dir: dir} }

// DefaultDir is where sessions live: ~/.vigil/sessions.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".vigil", "sessions"), nil
}

// HostOf returns the host[:port] of a URL, lower-cased, for session binding.
func HostOf(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("cannot take a host from %q", rawURL)
	}
	return strings.ToLower(u.Host), nil
}

func (s *Store) path(name string) (string, error) {
	if !validName.MatchString(name) {
		return "", fmt.Errorf("invalid session name %q: use letters, digits, '.', '_' or '-' (max 64)", name)
	}
	return filepath.Join(s.dir, name+".json"), nil
}

// Save writes sess, replacing any session of the same name. The file is
// private to the user because it holds live credentials.
func (s *Store) Save(sess Saved) error {
	p, err := s.path(sess.Name)
	if err != nil {
		return err
	}
	if sess.Host == "" {
		return errors.New("a saved session needs a host")
	}
	if sess.Cookies == "" && len(sess.Headers) == 0 {
		return errors.New("nothing to save: the session has no cookies or headers")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create session directory: %w", err)
	}
	if sess.SavedAt.IsZero() {
		sess.SavedAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	key, err := loadKey(s.dir, true)
	if err != nil {
		return err
	}
	if data, err = seal(key, data); err != nil {
		return fmt.Errorf("encrypt session: %w", err)
	}
	// Write to a temp file then rename so a crash never leaves a half-written
	// session that the next scan would load.
	tmp, err := os.CreateTemp(s.dir, ".session-*")
	if err != nil {
		return fmt.Errorf("write session: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Load reads a session and checks it belongs to host. Pass host "" to skip the
// check (listing or showing a session).
func (s *Store) Load(name, host string) (Saved, error) {
	p, err := s.path(name)
	if err != nil {
		return Saved{}, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Saved{}, fmt.Errorf("no saved session named %q", name)
		}
		return Saved{}, err
	}
	// Only sealed files need the key; a legacy plaintext file loads without it.
	if strings.HasPrefix(strings.TrimSpace(string(data)), sealPrefix) {
		key, kerr := loadKey(s.dir, false)
		if kerr != nil {
			return Saved{}, kerr
		}
		if data, _, err = open(key, data); err != nil {
			return Saved{}, fmt.Errorf("session %q: %w", name, err)
		}
	}
	var sess Saved
	if err := json.Unmarshal(data, &sess); err != nil {
		return Saved{}, fmt.Errorf("session %q is corrupt: %w", name, err)
	}
	if host != "" && !strings.EqualFold(sess.Host, host) {
		return Saved{}, fmt.Errorf("%w: %q was saved for %s, not %s", ErrHostMismatch, name, sess.Host, host)
	}
	return sess, nil
}

// List returns every saved session, newest first. Unreadable files are skipped.
func (s *Store) List() ([]Saved, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Saved
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() {
			continue
		}
		if sess, err := s.Load(name, ""); err == nil {
			out = append(out, sess)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SavedAt.After(out[j].SavedAt) })
	return out, nil
}

// Delete removes a saved session.
func (s *Store) Delete(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no saved session named %q", name)
		}
		return err
	}
	return nil
}
