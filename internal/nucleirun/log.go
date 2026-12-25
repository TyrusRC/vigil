package nucleirun

import (
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// newLogWriter returns nuclei's writer with only its error log, so the lines
// are exactly those of `nuclei -elog`.
func newLogWriter(path string) (*output.StandardWriter, error) {
	options := types.DefaultOptions()
	options.ErrorLogFile = path
	options.Silent = true
	return output.NewStandardWriter(options)
}
