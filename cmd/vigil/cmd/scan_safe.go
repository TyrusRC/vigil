package cmd

import (
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"github.com/TyrusRC/vigil/internal/scanner"
)

// safeMode is --safe: no checks that store data, lock accounts, load the target
// or send anything to a third party.
var safeMode bool

// unsafeChecks are the detector switches --safe turns off, by reason. They are
// fields of scanner.InternalScanConfig. A new detector that does any of this
// belongs here.
var unsafeChecks = map[string][]string{
	"stores or changes data": {
		"EnableSecondOrder", "EnableStoredXSS", "EnableFileUpload", "EnableFileOps", "EnableMassAssign",
		"EnableProtoPollServer", "EnableRSCInject", "EnableVerbTamper", "EnableGraphQLAdvanced", "SubmitForms",
		"EnableCSRF", "EnableWebhookSig", // repeat accepted POSTs on state-changing endpoints
	},
	"can lock accounts or send mail": {
		"EnableWeakPwd", "EnableDupReg", "EnableDefaultCreds", "EnablePasswordReset", "EnableMFABypass", "EnableEmailInj",
		"EnableAuth", "EnableTimingEnum", "EnableTypeJuggling", // repeated login attempts
	},
	"can affect other users or load the target": {
		"EnableSmuggling", "EnableHTTP2Desync", "EnableHTTP3Desync", "EnableHTTP2Advanced", "EnableCachePoisoning",
		"EnableRaceCond", "EnableHTTP2Race", "EnableRateLimit", "EnableReDoS", "EnableLongPwdDoS", "EnableGraphQLDoS",
		"EnableH2Reset", "EnableH2Continue", "EnableH2MadeReset",
	},
	// Bucket names, package names, library versions and takeover candidates are
	// looked up at cloud providers, the npm registry, NVD and hosting services.
	"contacts third parties": {"EnableArchiveURLs", "EnableOOB", "EnableCloud", "EnableDepConfusion", "EnableJSDep", "EnableSubTakeover"},
}

// unsafeTemplateTags are Nuclei template tags --safe leaves out.
var unsafeTemplateTags = []string{"dos", "intrusive", "fuzz", "fuzzing", "brute-force", "bruteforce", "default-login", "fileupload", "file-upload"}

// applySafe enforces --safe. It must run after every other flag has been
// applied, because it wins over all of them. Checks the user asked for by name
// and will not get are listed on w.
func applySafe(cfg *scanner.InternalScanConfig, w io.Writer) {
	makeSafe(cfg)
	// External tools decide for themselves what they send.
	internalOnly = true
	reportOverridden(w)
}

// makeSafe turns off in cfg what --safe leaves out.
func makeSafe(cfg *scanner.InternalScanConfig) {
	v := reflect.ValueOf(cfg).Elem()
	for _, fields := range unsafeChecks {
		for _, f := range fields {
			v.FieldByName(f).SetBool(false)
		}
	}
	cfg.Safe = true
	cfg.AllowDestructive = false
	cfg.ExcludeTemplateTags = append(cfg.ExcludeTemplateTags, unsafeTemplateTags...)
	// The spec runner calls documented write operations and tries PUT, PATCH and
	// DELETE where they are not documented.
	cfg.APISpecURL = ""
}

// reportOverridden lists on w the checks that were asked for by name and are off.
func reportOverridden(w io.Writer) {
	var ignored []string
	for flag, set := range map[string]bool{
		"--stored-xss": storedXSSOpt && level < 2, "--mass-assign": massAssign, "--proto-pollution-server": protoPollSrv,
		"--submit-forms": submitForms, "--default-creds": defaultCreds, "--rate-limit": rateLimit, "--redos": redosOpt,
		"--h2-reset": h2ResetOpt, "--h2-continuation": h2ContinueOpt, "--h2-madeyoureset": h2MadeResetOpt,
		"--nuclei": useNucleiBinary, "--registration-url": registrationURL != "",
		"--archive-urls": archiveURLs,
	} {
		if set {
			ignored = append(ignored, flag)
		}
	}
	if len(ignored) > 0 {
		sort.Strings(ignored)
		fmt.Fprintf(w, "[!] --safe overrides: %s\n", strings.Join(ignored, ", "))
	}
}
