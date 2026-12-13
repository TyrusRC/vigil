package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/scanner"
)

// Speed presets for --speed. One word instead of tuning rate and concurrency
// by hand; an explicit --rate or --request-timeout always wins over a preset.
const (
	speedSlow   = "slow"
	speedNormal = "normal"
	speedFast   = "fast"
)

// speedPreset is what a --speed value means.
type speedPreset struct {
	ratePerSec          float64 // 0 = unlimited
	paramConcurrency    int
	detectorConcurrency int
}

var speedPresets = map[string]speedPreset{
	// slow is for fragile or rate-limited targets (and bug-bounty scope rules).
	speedSlow: {ratePerSec: 5, paramConcurrency: 2, detectorConcurrency: 1},
	// normal keeps the scanner defaults.
	speedNormal: {},
	// fast is for targets you own and can load.
	speedFast: {paramConcurrency: 20, detectorConcurrency: 5},
}

// resolveSpeed validates --speed and applies it. It must run before
// applyCLIFlags. Only values the user did not set explicitly are filled in.
func resolveSpeed(cmd *cobra.Command) error {
	if speed == "" {
		return nil
	}
	preset, ok := speedPresets[speed]
	if !ok {
		return fmt.Errorf("invalid --speed %q (want slow, normal or fast)", speed)
	}
	if !cmd.Flags().Changed("rate") && preset.ratePerSec > 0 {
		ratePerSec = preset.ratePerSec
	}
	speedParamConc, speedDetectorConc = preset.paramConcurrency, preset.detectorConcurrency
	return nil
}

// applySpeed copies the resolved preset and --request-timeout into the config.
func applySpeed(cfg *scanner.InternalScanConfig) {
	if speedParamConc > 0 {
		cfg.ParamConcurrency = speedParamConc
	}
	if speedDetectorConc > 0 {
		cfg.DetectorConcurrency = speedDetectorConc
	}
	if requestTimeout > 0 {
		cfg.RequestTimeout = requestTimeout
	}
}
