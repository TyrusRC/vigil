package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/nucleirun"
	"github.com/TyrusRC/vigil/internal/scope"
)

var templatesOpts struct {
	list, templates, denyFile, errorLog, resolversFile, headersFile, oobServer, proxy, summary string
	extra, severities, tags, excludeTags, scopeHosts, excludePaths, headers, denyHosts         []string
	protocol, level                                                                            string
	rate, threads                                                                              int
	restrictLocal, allowPost, dryRun                                                           bool
}

var templatesCmd = &cobra.Command{
	Use:   "templates [target]",
	Short: "Run signed Nuclei templates with the embedded Nuclei engine",
	Long: `Run signed Nuclei templates against targets, one protocol per run.
Matches are written to stdout as JSON lines in Nuclei's format.

Only signed templates run. To trust your own signature, set
NUCLEI_USER_CERTIFICATE to the public certificate (a certificate left in
nuclei's keys directory is trusted too). Templates that change or
run something on a target, flood it or log in with default credentials never
run, and no out-of-band server is contacted unless --oob-server names one.

The light and standard levels send only GET and HEAD requests; templates that
also POST run with --allow-post, or at the maximum and custom levels.

A run is incomplete, and exits non-zero, when the engine rejects a selected
template or, over http, gives up on a target after errors or gets no answer
from it.`,
	Example: `  vigil templates --templates ./nuclei-templates --level light https://app.example.com
  vigil templates --templates ./nuclei-templates --protocol dns -l names.txt`,
	Args:          cobra.MaximumNArgs(1),
	RunE:          runTemplates,
	SilenceUsage:  true,
	SilenceErrors: false,
}

func init() {
	o := &templatesOpts
	f := templatesCmd.Flags()
	f.StringVarP(&o.list, "list", "l", "", "File with one target per line: URLs (http), host names (dns) or host:port (ssl)")
	f.StringVar(&o.templates, "templates", "", "Template bundle; --level picks the parts that run")
	f.StringArrayVar(&o.extra, "extra-templates", nil, "Template file or directory to run whole, whatever the level (repeatable)")
	f.StringVar(&o.protocol, "protocol", "http", "Protocol: http, dns or ssl")
	f.StringVar(&o.level, "level", "standard", "light, standard, maximum or custom")
	f.BoolVar(&o.allowPost, "allow-post", false, "Also run templates that send POST or other methods at the light and standard levels; they can change data")
	f.StringSliceVar(&o.severities, "severity", nil, "Only these severities")
	f.StringSliceVar(&o.tags, "tags", nil, "Only templates with one of these tags")
	f.StringSliceVar(&o.excludeTags, "exclude-tags", nil, "Also leave out these tags")
	f.StringVar(&o.denyFile, "exclude-id-file", "", "Also leave out the template ids listed in this file")
	f.StringArrayVar(&o.scopeHosts, "scope-host", nil, "Scoped hosts (default: the targets' hosts)")
	f.StringArrayVar(&o.excludePaths, "exclude-path", nil, "Leave out templates requesting a path that matches (repeatable)")
	f.StringSliceVar(&o.denyHosts, "exclude-host", nil, "Never connect to these hosts or CIDRs")
	f.BoolVar(&o.restrictLocal, "restrict-local", false, "Never connect to private or loopback addresses")
	f.IntVar(&o.rate, "rate", 50, "Requests per second (does not limit the ssl protocol's handshakes)")
	f.IntVarP(&o.threads, "concurrency", "c", 10, "Templates run at a time")
	f.StringArrayVarP(&o.headers, "header", "H", nil, "Header sent with every HTTP request (repeatable)")
	f.StringVar(&o.headersFile, "header-file", "", "File with one 'Name: value' header per line (keeps secrets off the command line)")
	f.StringVar(&o.resolversFile, "resolvers", "", "File with one DNS resolver per line (default: public resolvers, which then see the names)")
	f.StringVar(&o.proxy, "proxy", "", "HTTP or SOCKS5 proxy")
	f.StringVar(&o.oobServer, "oob-server", "", "Your interactsh server; without it templates needing callbacks do not run (token: VIGIL_OOB_TOKEN)")
	f.StringVar(&o.errorLog, "error-log", "", "Write one JSON line per failed request (nuclei -elog format)")
	f.StringVar(&o.summary, "summary", "", "Write what was selected, rejected and matched to this JSON file")
	f.BoolVar(&o.dryRun, "dry-run", false, "Print the selected templates and send nothing")
	templatesCmd.MarkFlagsOneRequired("templates", "extra-templates")
	rootCmd.AddCommand(templatesCmd)
}

func runTemplates(cmd *cobra.Command, args []string) error {
	o := &templatesOpts
	targets := args
	headers := o.headers
	var resolvers []string
	var err error
	if o.list != "" {
		if targets, err = readLines(o.list); err != nil {
			return fmt.Errorf("--list: %w", err)
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("no targets: give one or use --list")
	}
	if o.headersFile != "" {
		lines, err := readLines(o.headersFile)
		if err != nil {
			return fmt.Errorf("--header-file: %w", err)
		}
		headers = append(headers, lines...)
	}
	if o.resolversFile != "" {
		if resolvers, err = readLines(o.resolversFile); err != nil {
			return fmt.Errorf("--resolvers: %w", err)
		}
	}

	if o.proxy != "" && (o.protocol != "http" || o.restrictLocal || len(o.denyHosts) > 0) {
		return fmt.Errorf("--proxy only carries http, and cannot be combined with --restrict-local or --exclude-host")
	}
	if err := nucleirun.ValidateProxy(o.proxy); err != nil {
		return fmt.Errorf("--proxy: %w", err)
	}
	guard, err := templateScope(targets, o.scopeHosts, o.excludePaths)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if !guard.InScope(asURL(t)) {
			return fmt.Errorf("target %q is outside the scope; nothing was sent", t)
		}
	}

	filter := nucleirun.Filter{
		Protocol:    o.protocol,
		Severities:  o.severities,
		Tags:        o.tags,
		ExcludeTags: o.excludeTags,
		AllowOOB:    o.oobServer != "",
		AllowPOST:   o.allowPost || o.level == string(nucleirun.Maximum) || o.level == string(nucleirun.Custom),
		Excluded:    excludedForAny(guard, targets),
	}
	if o.denyFile != "" {
		data, err := os.ReadFile(o.denyFile)
		if err != nil {
			return fmt.Errorf("--exclude-id-file: %w", err)
		}
		filter.DenyIDs = nucleirun.ParseIDList(string(data))
	}
	// Result paths and payload files are relative to the bundle.
	bundle := o.templates
	var roots []string
	if bundle != "" {
		if roots, err = templateRoots(bundle, o.level, o.protocol); err != nil {
			return err
		}
	} else if info, err := os.Stat(o.extra[0]); err != nil {
		return fmt.Errorf("--extra-templates: %w", err)
	} else if bundle = o.extra[0]; !info.IsDir() {
		bundle = filepath.Dir(bundle)
	}
	selection, err := filter.Select(append(roots, o.extra...))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[*] %d templates selected\n", len(selection.Templates))
	if o.dryRun {
		for reason, n := range selection.Dropped {
			fmt.Fprintf(os.Stderr, "[*] left out %d: %s\n", n, reason)
		}
		for _, t := range selection.Templates {
			fmt.Fprintln(cmd.OutOrStdout(), t.ID)
		}
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	summary, runErr := nucleirun.Run(ctx, nucleirun.Options{
		Targets:       targets,
		Root:          bundle,
		Selection:     selection,
		Rate:          o.rate,
		Threads:       o.threads,
		Headers:       headers,
		Resolvers:     resolvers,
		RestrictLocal: o.restrictLocal,
		DenyHosts:     o.denyHosts,
		Proxy:         o.proxy,
		OOBServer:     o.oobServer,
		OOBToken:      os.Getenv("VIGIL_OOB_TOKEN"),
		ErrorLog:      o.errorLog,
		Results:       cmd.OutOrStdout(),
		InScope:       guard.InScope,
	})
	if n := len(summary.Rejected); n > 0 {
		fmt.Fprintf(os.Stderr, "[!] %d templates not loaded by the engine (unsigned, wrong signature or invalid)\n", n)
	}
	if n := len(summary.SkippedHosts); n > 0 {
		fmt.Fprintf(os.Stderr, "[!] %d targets given up on after errors: %s\n", n, strings.Join(summary.SkippedHosts, ", "))
	}
	fmt.Fprintf(os.Stderr, "[+] %d templates run, %d matches\n", summary.Loaded, summary.Matches)
	if runErr == nil && len(summary.Rejected)+len(summary.SkippedHosts) > 0 {
		runErr = fmt.Errorf("incomplete run: %d templates rejected, %d targets skipped", len(summary.Rejected), len(summary.SkippedHosts))
	}
	if o.summary != "" {
		if err := writeSummary(o.summary, selection, summary, runErr == nil); err != nil {
			return err
		}
	}
	return runErr
}

// templateRoots returns the existing parts of the bundle that level runs.
func templateRoots(bundle, level, protocol string) ([]string, error) {
	dirs, err := nucleirun.LevelDirs(nucleirun.Level(level), protocol)
	if err != nil {
		return nil, err
	}
	var roots []string
	for _, d := range dirs {
		path := filepath.Join(bundle, d)
		if _, err := os.Stat(path); err == nil {
			roots = append(roots, path)
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("%s has none of %v (use --extra-templates for your own layout)", bundle, dirs)
	}
	return roots, nil
}

func writeSummary(path string, selection nucleirun.Selection, summary nucleirun.Summary, complete bool) error {
	ids := make([]string, len(selection.Templates))
	for i, t := range selection.Templates {
		ids[i] = t.ID
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("--summary: %w", err)
	}
	enc := json.NewEncoder(f)
	err = enc.Encode(map[string]any{
		"complete": complete, "selected": ids, "loaded": summary.Loaded,
		"rejected": summary.Rejected, "skipped_hosts": summary.SkippedHosts, "dropped": selection.Dropped, "matches": summary.Matches,
	})
	return joinClose(err, f)
}

func joinClose(err error, c io.Closer) error {
	if cerr := c.Close(); err == nil {
		return cerr
	}
	return err
}

// asURL gives a host name or host:port the scheme the scope guard parses.
func asURL(target string) string {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	return strings.TrimRight(target, "/")
}

// excludedForAny reports whether a template path is excluded on any target,
// whether it is joined to the site root ({{RootURL}}) or to the target's own
// path ({{BaseURL}}).
func excludedForAny(guard *scope.Scope, targets []string) func(string) bool {
	return func(path string) bool {
		path = "/" + strings.TrimPrefix(path, "/")
		for _, t := range targets {
			u, err := url.Parse(asURL(t))
			if err != nil {
				return true
			}
			origin := u.Scheme + "://" + u.Host
			if guard.Excluded(origin+path) || guard.Excluded(origin+strings.TrimRight(u.EscapedPath(), "/")+path) {
				return true
			}
		}
		return false
	}
}

// templateScope limits a run to hosts, by default those of its targets, and
// leaves out the usual session-ending paths.
func templateScope(targets, hosts, exclude []string) (*scope.Scope, error) {
	if len(hosts) == 0 {
		for _, t := range targets {
			u, err := url.Parse(asURL(t))
			if err != nil || u.Hostname() == "" {
				return nil, fmt.Errorf("invalid target %q", t)
			}
			hosts = append(hosts, u.Hostname())
		}
	}
	guard, err := scope.New(hosts, nil, exclude, true)
	if err != nil {
		return nil, fmt.Errorf("invalid scope: %w", err)
	}
	return guard, nil
}
