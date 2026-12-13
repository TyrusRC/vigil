package update

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Settings are the user's update preferences, stored beside the update cache.
type Settings struct {
	// Auto installs a newer release after a command finishes (it takes effect
	// on the next run). Off by default: replacing the binary is the user's call.
	Auto bool `json:"auto"`
}

func settingsPath(dir string) string { return filepath.Join(dir, "update-settings.json") }

// LoadSettings reads the settings under dir; a missing or unreadable file
// yields the defaults.
func LoadSettings(dir string) Settings {
	var s Settings
	data, err := os.ReadFile(settingsPath(dir))
	if err != nil || json.Unmarshal(data, &s) != nil {
		return Settings{}
	}
	return s
}

// SaveSettings writes the settings under dir.
func SaveSettings(dir string, s Settings) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath(dir), data, 0o600)
}
