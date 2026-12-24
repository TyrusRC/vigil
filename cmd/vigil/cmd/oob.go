package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/detection/oob"
	"github.com/TyrusRC/vigil/internal/scanner"
)

var (
	// oobServer is --oob-server, or oob_server from the config file.
	oobServer string
	// fileOOBServer and fileOOBToken are the values read from the config file.
	fileOOBServer string
	fileOOBToken  string
	// envOOBToken is VIGIL_OOB_TOKEN, kept here once taken out of the
	// environment.
	envOOBToken string
)

const oobConfigUsage = "Path to a YAML config file for oob_server / oob_token (auto-detects vigil.yaml in the working dir)"

// oobSettings is the OOB server the operator chose; the zero value means the
// public servers. The token has no flag, so it never appears in argv.
type oobSettings struct {
	server string
	token  string
}

func addOOBFlag(cmd *cobra.Command) {
	cmd.Flags().StringVar(&oobServer, "oob-server", "",
		"Self-hosted interactsh server, host or URL (default: public servers); auth token from "+oob.TokenEnv)
}

// resolveOOB validates the chosen server and picks its token: VIGIL_OOB_TOKEN,
// else the config file's. The file's token belongs to the file's server, so it
// is not sent to a different one given on the command line.
//
// named says the operator chose the server with --oob-server or --config. A
// vigil.yaml found in the working directory may be someone else's, so it cannot
// direct VIGIL_OOB_TOKEN anywhere.
func resolveOOB(named bool) (oobSettings, error) {
	// External tools must not inherit the token.
	if env, ok := os.LookupEnv(oob.TokenEnv); ok {
		envOOBToken = env
		_ = os.Unsetenv(oob.TokenEnv)
	}
	server, err := oob.NormalizeServer(oobServer)
	if err != nil || server == "" {
		return oobSettings{}, err
	}
	token := envOOBToken
	if token != "" && !named {
		return oobSettings{}, fmt.Errorf("%s is set, but the OOB server comes from an auto-detected config file: confirm it with --config or --oob-server", oob.TokenEnv)
	}
	if token == "" && fileOOBToken != "" {
		fileServer, ferr := oob.NormalizeServer(fileOOBServer)
		if ferr == nil && (fileServer == "" || fileServer == server) {
			token = fileOOBToken
			fmt.Fprintf(os.Stderr, "[!] Warning: OOB token read from config file; prefer the %s env var and keep config files out of version control\n", oob.TokenEnv)
		}
	}
	return oobSettings{server: server, token: token}, nil
}

// oobNamed reports whether the server was chosen by the operator.
func oobNamed(cmd *cobra.Command) bool {
	return configPath != "" || flagChanged(cmd, "oob-server")
}

// loadOOBSettings is resolveOOB for the commands that read only the OOB keys
// of the config file (web, mcp).
func loadOOBSettings(cmd *cobra.Command) (oobSettings, error) {
	fileOOBServer, fileOOBToken = "", ""
	if path, found := resolveConfigPath(configPath, fileExists); found {
		fc, err := loadFileConfig(path)
		if err != nil {
			return oobSettings{}, err
		}
		fileOOBServer, fileOOBToken = fc.OOBServer, fc.OOBToken
		oobServer = pickString(flagChanged(cmd, "oob-server"), oobServer, fc.OOBServer)
	}
	return resolveOOB(oobNamed(cmd))
}

// apply sets the server on a scan configuration. EnableOOB is left alone, so
// --no-oob, --safe and profiles without OOB still win.
func (o oobSettings) apply(cfg *scanner.InternalScanConfig) {
	cfg.OOBServer, cfg.OOBToken = o.server, o.token
	switch {
	case o.server == "":
	case cfg.EnableOOB:
		fmt.Fprintf(os.Stderr, "[*] OOB server: %s\n", o.server)
	default:
		fmt.Fprintln(os.Stderr, "[!] OOB server not used: OOB testing is off (--no-oob, --safe or the profile)")
	}
}
