package nucleirun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	updateutils "github.com/projectdiscovery/utils/update"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

// Options configures a run. The zero value of an optional field is safe.
type Options struct {
	Targets []string
	// Root is the template bundle: paths in results are relative to it, and
	// payload files are only read from inside it.
	Root      string
	Selection Selection
	Rate      int // requests per second
	Threads   int // templates at a time
	Headers   []string
	Resolvers []string
	// RestrictLocal refuses connections to private and loopback addresses.
	RestrictLocal bool
	// DenyHosts are never connected to.
	DenyHosts []string
	Proxy     string
	// OOBServer enables out-of-band checks against this server only.
	OOBServer, OOBToken string
	// ErrorLog, when set, receives one JSON line per failed request.
	ErrorLog string
	// Results receives one JSON line per match, in nuclei's format.
	Results io.Writer
	// InScope, when set, drops results located elsewhere.
	InScope func(string) bool
}

// Summary says what a run did.
type Summary struct {
	Loaded int
	// Rejected are selected templates the engine refused, chiefly for a
	// missing or wrong signature.
	Rejected []string
	Matches  int
	// SkippedHosts are targets the engine gave up on after errors, or that
	// answered no request: templates did not test them.
	SkippedHosts []string
}

// ValidateProxy rejects a proxy the engine cannot use. It would ignore such a
// setting and connect directly.
func ValidateProxy(proxy string) error {
	if proxy == "" {
		return nil
	}
	if err := vigilhttp.ValidateProxy(proxy); err != nil {
		return err
	}
	u, err := url.Parse(proxy)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
		return fmt.Errorf("invalid proxy URL %q: use http, https or socks5", proxy)
	}
	return nil
}

// skipTracker watches the engine's host error cache, which sees the outcome of
// every HTTP request, for targets that were not tested.
type skipTracker struct {
	hosterrorscache.CacheInterface
	mu                       sync.Mutex
	hosts, failed, succeeded map[string]bool
}

func (s *skipTracker) MarkFailedOrRemove(protoType string, ctx *contextargs.Context, err error) {
	s.CacheInterface.MarkFailedOrRemove(protoType, ctx, err)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.failed[ctx.MetaInput.Input] = true
	} else {
		s.succeeded[ctx.MetaInput.Input] = true
	}
}

// skipped lists the targets given up on and those where every request failed.
func (s *skipTracker) skipped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := maps.Clone(s.hosts)
	for h := range s.failed {
		if !s.succeeded[h] {
			all[h] = true
		}
	}
	return slices.Sorted(maps.Keys(all))
}

func (s *skipTracker) Check(protoType string, ctx *contextargs.Context) bool {
	skip := s.CacheInterface.Check(protoType, ctx)
	if skip {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.hosts[ctx.MetaInput.Input] = true
	}
	return skip
}

const (
	defaultRate    = 50
	defaultThreads = 10
	maxHostErrors  = 30
	requestTimeout = 10 // seconds
)

// restrict sets what the SDK has no function for.
func restrict(opts Options) nuclei.NucleiSDKOptions {
	return func(e *nuclei.NucleiEngine) error {
		o := e.Options()
		o.DisableRedirects = true  // a redirect may leave the target
		o.DisableClustering = true // failed requests then name their template
		o.EnableCloudUpload, o.ScanID = false, ""
		o.ExcludeTargets = opts.DenyHosts
		if opts.Proxy != "" {
			// The SDK does not read Options.Proxy.
			if strings.HasPrefix(opts.Proxy, "socks5://") {
				o.AliveSocksProxy = opts.Proxy
			} else {
				o.AliveHttpProxy = opts.Proxy
			}
		}
		return nil
	}
}

type emptyReply struct{}

func (emptyReply) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r,
	}, nil
}

// refuseVersionCheck answers the engine's version lookup locally. The SDK sends
// it to projectdiscovery.io at start, even with update checks disabled.
var refuseVersionCheck = sync.OnceFunc(func() {
	if updateutils.DefaultHttpClient != nil {
		updateutils.DefaultHttpClient.Transport = emptyReply{}
	}
})

// Run executes the selected templates against the targets. Only signed
// templates run.
func Run(ctx context.Context, opts Options) (Summary, error) {
	var summary Summary
	if len(opts.Targets) == 0 {
		return summary, errors.New("no targets")
	}
	if len(opts.Selection.Templates) == 0 {
		return summary, errors.New("no templates selected")
	}
	for _, target := range opts.Targets {
		if hasCredentials(target) {
			// They would be copied into results and the error log.
			return summary, errors.New("a target holds credentials: send them as a header instead")
		}
	}
	if err := ValidateProxy(opts.Proxy); err != nil {
		return summary, err
	}
	// The scheme is matched by prefix below.
	if u, err := url.Parse(opts.Proxy); err == nil {
		opts.Proxy = u.String()
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return summary, err
	}
	config.DefaultConfig.DisableUpdateCheck()
	config.DefaultConfig.SetTemplatesDir(root)

	paths := make([]string, len(opts.Selection.Templates))
	for i, t := range opts.Selection.Templates {
		if paths[i], err = filepath.Abs(t.Path); err != nil {
			return summary, err
		}
	}
	rate, threads := opts.Rate, opts.Threads
	if rate <= 0 {
		rate = defaultRate
	}
	if threads <= 0 {
		threads = defaultThreads
	}

	// The engine logs through gologger's shared logger; stdout is for results.
	logger := gologger.DefaultLogger
	logger.SetMaxLevel(levels.LevelSilent)
	writer, err := newErrorWriter(opts.ErrorLog)
	if err != nil {
		return summary, err
	}
	defer writer.Close()

	concurrency := nuclei.Concurrency{
		TemplateConcurrency: threads, HostConcurrency: threads, HeadlessHostConcurrency: 1,
		HeadlessTemplateConcurrency: 1, JavascriptTemplateConcurrency: 1,
		TemplatePayloadConcurrency: threads, ProbeConcurrency: threads,
	}
	options := []nuclei.NucleiSDKOptions{
		nuclei.WithLogger(logger),
		nuclei.DisableUpdateCheck(),
		nuclei.SignedTemplatesOnly(),
		nuclei.DisableTemplateCache(),
		nuclei.WithSandboxOptions(false, opts.RestrictLocal),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: paths}),
		nuclei.WithGlobalRateLimitCtx(ctx, rate, time.Second),
		nuclei.WithConcurrency(concurrency),
		nuclei.UseOutputWriter(writer),
		// Uses the thread count, so it comes after WithConcurrency.
		nuclei.WithNetworkConfig(nuclei.NetworkConfig{
			MaxHostError: maxHostErrors, Retries: 1, Timeout: requestTimeout,
			InternalResolversList: opts.Resolvers,
		}),
	}
	if len(opts.Headers) > 0 {
		options = append(options, nuclei.WithHeaders(opts.Headers))
	}
	// Always set: left out, the SDK uses the public interactsh servers. It
	// ignores Options.NoInteractsh.
	options = append(options, nuclei.WithInteractshOptions(nuclei.InteractshOpts{
		NoInteractsh: opts.OOBServer == "",
		ServerURL:    opts.OOBServer, Authorization: opts.OOBToken,
		// Plain HTTP would send the token in the clear.
		DisableHttpFallback: true,
		CacheSize:           5000, Eviction: time.Minute, CooldownPeriod: 5 * time.Second,
		PollDuration: 5 * time.Second,
	}))
	// Last, so nothing above undoes it. The network policy is built from these
	// while the engine starts.
	options = append(options, restrict(opts))

	refuseVersionCheck()
	engine, err := nuclei.NewNucleiEngineCtx(ctx, options...)
	if err != nil {
		return summary, fmt.Errorf("start the template engine: %w", err)
	}
	defer engine.Close()

	// Before the templates are loaded: each takes a copy of these options.
	var tracker *skipTracker
	if executer := engine.GetExecuterOptions(); executer.HostErrorsCache != nil {
		tracker = &skipTracker{CacheInterface: executer.HostErrorsCache,
			hosts: map[string]bool{}, failed: map[string]bool{}, succeeded: map[string]bool{}}
		executer.HostErrorsCache = tracker
	}

	if err := engine.LoadAllTemplates(); err != nil {
		return summary, fmt.Errorf("load templates: %w", err)
	}
	loaded := map[string]bool{}
	for _, t := range engine.GetTemplates() {
		loaded[t.Path] = true
	}
	summary.Loaded = len(loaded)
	for _, p := range paths {
		if !loaded[p] {
			summary.Rejected = append(summary.Rejected, relative(root, p))
		}
	}
	if summary.Loaded == 0 {
		return summary, errors.New("the engine loaded no template: are they signed by a trusted certificate?")
	}

	engine.LoadTargets(opts.Targets, false)
	var mu sync.Mutex
	var writeErr error
	err = engine.ExecuteCallbackWithCtx(ctx, func(event *output.ResultEvent) {
		if !event.MatcherStatus && event.Error != "" {
			return // the engine's notice of a skipped host, not a match
		}
		if opts.InScope != nil && !opts.InScope(locationOf(event)) {
			return
		}
		out := *event
		if out.TemplatePath != "" {
			out.Template = relative(root, out.TemplatePath)
		}
		// Requests and responses can hold the scan's credentials and the
		// target's secrets.
		out.Request, out.Response, out.CURLCommand, out.TemplateEncoded = "", "", "", ""
		out.TemplatePath, out.Interaction = "", nil
		line, err := json.Marshal(&out)
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			_, err = opts.Results.Write(append(line, '\n'))
		}
		if err != nil {
			writeErr = err
			return
		}
		summary.Matches++
	})
	if tracker != nil {
		summary.SkippedHosts = tracker.skipped()
	}
	return summary, errors.Join(err, writeErr)
}

func hasCredentials(target string) bool {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	return err != nil || u.User != nil
}

func relative(root, path string) string {
	if rel, err := filepath.Rel(root, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return path
}

// locationOf is what of a result is checked against the scope.
func locationOf(event *output.ResultEvent) string {
	switch event.Type {
	case "dns":
		return "dns://" + event.Host
	case "ssl":
		return "ssl://" + event.Matched
	}
	return event.Matched
}

// errorWriter keeps nuclei's error log and ignores every other output event;
// results arrive through the callback.
type errorWriter struct{ log *output.StandardWriter }

func newErrorWriter(path string) (*errorWriter, error) {
	if path == "" {
		return &errorWriter{}, nil
	}
	log, err := newLogWriter(path)
	if err != nil {
		return nil, fmt.Errorf("error log: %w", err)
	}
	return &errorWriter{log: log}, nil
}

func (w *errorWriter) Request(template, input, protocol string, err error) {
	if w.log != nil && err != nil {
		w.log.Request(template, input, protocol, err)
	}
}

func (w *errorWriter) Close() {
	if w.log != nil {
		w.log.Close()
		w.log = nil
	}
}

func (w *errorWriter) Colorizer() *aurora.Aurora                       { return aurora.New(aurora.WithColors(false)) }
func (w *errorWriter) Write(*output.ResultEvent) error                 { return nil }
func (w *errorWriter) WriteFailure(*output.InternalWrappedEvent) error { return nil }
func (w *errorWriter) RequestStatsLog(string, string)                  {}
func (w *errorWriter) WriteStoreDebugData(_, _, _, _ string)           {}
func (w *errorWriter) ResultCount() int                                { return 0 }
