package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/detection/oob"
	"github.com/TyrusRC/vigil/internal/scanner"
)

func resetOOB(t *testing.T) {
	t.Helper()
	t.Setenv(oob.TokenEnv, "")
	clear := func() { oobServer, fileOOBServer, fileOOBToken, envOOBToken, configPath = "", "", "", "", "" }
	clear()
	t.Cleanup(clear)
}

func TestResolveOOB(t *testing.T) {
	cases := []struct {
		name                          string
		server, fileServer, fileToken string
		env, wantServer, wantToken    string
	}{
		{name: "public ignores tokens", env: "e", fileToken: "f"},
		{name: "env token", server: "a.example", env: "e", wantServer: "https://a.example", wantToken: "e"},
		{name: "env beats file", server: "a.example", fileServer: "a.example", fileToken: "f", env: "e", wantServer: "https://a.example", wantToken: "e"},
		{name: "file token", server: "a.example", fileServer: "https://a.example", fileToken: "f", wantServer: "https://a.example", wantToken: "f"},
		{name: "file token, flag server", server: "a.example", fileToken: "f", wantServer: "https://a.example", wantToken: "f"},
		{name: "file token stays with file server", server: "b.example", fileServer: "a.example", fileToken: "f", wantServer: "https://b.example"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetOOB(t)
			t.Setenv(oob.TokenEnv, c.env)
			oobServer, fileOOBServer, fileOOBToken = c.server, c.fileServer, c.fileToken
			got, err := resolveOOB(true)
			if err != nil {
				t.Fatal(err)
			}
			if got.server != c.wantServer || got.token != c.wantToken {
				t.Errorf("got %q / %q", got.server, got.token)
			}
		})
	}

	resetOOB(t)
	oobServer = "ftp://a.example"
	if _, err := resolveOOB(true); err == nil {
		t.Error("invalid server accepted")
	}
}

func TestLoadOOBSettings_ConfigFileAndFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vigil.yaml")
	if err := os.WriteFile(path, []byte("oob_server: file.example\noob_token: filetok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newCmd := func() *cobra.Command {
		c := &cobra.Command{Use: "x"}
		addOOBFlag(c)
		return c
	}

	resetOOB(t)
	c := newCmd()
	configPath = path
	got, err := loadOOBSettings(c)
	if err != nil || got.server != "https://file.example" || got.token != "filetok" {
		t.Errorf("config file: %+v, %v", got, err)
	}

	resetOOB(t)
	c = newCmd()
	configPath = path
	if err := c.Flags().Set("oob-server", "flag.example"); err != nil {
		t.Fatal(err)
	}
	got, err = loadOOBSettings(c)
	if err != nil || got.server != "https://flag.example" || got.token != "" {
		t.Errorf("flag over file: %+v, %v", got, err)
	}
}

func TestResolveOOB_EnvTokenAndAutoDetectedFile(t *testing.T) {
	resetOOB(t)
	t.Setenv(oob.TokenEnv, "envtok")
	oobServer, fileOOBServer = "a.example", "a.example"
	if got, err := resolveOOB(false); err == nil || got.token != "" {
		t.Errorf("env token sent to an auto-detected server: %+v, %v", got, err)
	}
	if _, ok := os.LookupEnv(oob.TokenEnv); ok {
		t.Error("token left in the environment of child processes")
	}
}

func TestOOBSettingsApply_KeepsOOBDisabled(t *testing.T) {
	cfg := scanner.DefaultInternalConfig()
	cfg.EnableOOB = false
	oobSettings{server: "https://a.example", token: "t"}.apply(cfg)
	if cfg.EnableOOB {
		t.Error("a custom server must not re-enable OOB")
	}
}

func TestNoOOBTokenFlag(t *testing.T) {
	if scanCmd.Flags().Lookup("oob-token") != nil {
		t.Error("the token must not be accepted on the command line")
	}
	for _, c := range []*cobra.Command{scanCmd, webCmd, mcpCmd} {
		if c.Flags().Lookup("oob-server") == nil {
			t.Errorf("%s has no --oob-server", c.Name())
		}
	}
}
