package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/reporting"
)

var versionJSON bool

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the vigil version",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if versionJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				reporting.Engine
				Date          string `json:"date"`
				SchemaVersion string `json:"schema_version"`
			}{engineInfo(), date, reporting.SchemaVersion})
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "vigil %s\n", currentVersion())
		return err
	},
}

func init() {
	versionCmd.Flags().BoolVar(&versionJSON, "json", false, "Print name, version, commit, build date and report schema version as JSON")
	rootCmd.AddCommand(versionCmd)
}
