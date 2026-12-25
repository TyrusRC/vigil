package zap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/scope"
)

const (
	// Request rates of the ZAP part, on top of the limit of the whole scan.
	gentleRate = 10 // without attacks, and for Safe
	activeRate = 30

	// Time limits. Past them ZAP is stopped, its alerts so far are kept, and the
	// result says that it is not complete.
	passiveTime = 20 * time.Minute
	activeTime  = time.Hour
	// collectTime is kept back for reading the alerts.
	collectTime = 2 * time.Minute
	// lateTime is for reading them after an interrupt. Supervisors kill soon.
	lateTime = 4 * time.Second

	spiderDepth    = 5
	spiderChildren = 50 // per node of the site tree
	contextName    = "vigil"
	policyName     = "vigil"
	alertPage      = 500
	maxFindings    = 5000
)

// Strengths of the active scan.
const (
	StrengthLow    = "LOW"
	StrengthMedium = "MEDIUM"
	StrengthHigh   = "HIGH"
)

// Settings is what the operator decides about the ZAP part of a scan.
type Settings struct {
	Dir      string // see Find
	MemoryMB int    // Java heap; 0 means DefaultMemoryMB
	// Passive limits ZAP to following links with GET and looking at the
	// answers. Otherwise it also attacks what it found.
	Passive bool
	// Safe limits the attacks to GET and HEAD requests, without forms and with
	// fewer rules. It wins over SubmitForms and AllowDestructive.
	Safe bool
	// SubmitForms lets ZAP send POST requests and fill in forms.
	SubmitForms bool
	Strength    string // of the active scan; "" means StrengthMedium
	// AllowDestructive drops the built-in refusal of delete, logout, etc. links.
	AllowDestructive bool
	Definitions      []Definition
	// SkipRules are ids of rules that must not run, see Select.
	SkipRules []string
	Log       io.Writer // progress for people; nil for none
}

// Validate reports settings that cannot work.
func (s *Settings) Validate() error {
	if s.MemoryMB != 0 && (s.MemoryMB < minMemoryMB || s.MemoryMB > maxMemoryMB) {
		return fmt.Errorf("ZAP memory must be between %d and %d MB, got %d", minMemoryMB, maxMemoryMB, s.MemoryMB)
	}
	return checkDefinitions(s.Definitions)
}

func (s *Settings) methods() []string {
	switch {
	case s.Passive || s.Safe:
		return []string{"GET", "HEAD"}
	case s.SubmitForms:
		return []string{"GET", "HEAD", "OPTIONS", "POST"}
	default:
		return []string{"GET", "HEAD", "OPTIONS"}
	}
}

// rules returns the active rules for this safety level and selection.
func (s *Settings) rules() []string {
	return without(s.safetyRules(), s.SkipRules)
}

// without returns ids minus drop, leaving both alone.
func without(ids, drop []string) []string {
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return slices.Contains(drop, id) })
}

// passiveOff are the passive rules that do not run.
func (s *Settings) passiveOff() []string {
	return slices.Concat(quietPassiveRules, without(s.SkipRules, slices.Concat(activeRules, postRules)))
}

func (s *Settings) safetyRules() []string {
	switch {
	case s.Safe:
		return without(activeRules, unsafeRules)
	case s.SubmitForms:
		return slices.Concat(activeRules, postRules)
	default:
		return activeRules
	}
}

// Job is one ZAP run.
type Job struct {
	Settings
	Targets []string
	Scope   *scope.Scope
	// Client is the scan's HTTP client; see ProxyConfig.
	Client *vigilhttp.Client
}

// Result is what a run found.
type Result struct {
	Findings core.Findings
	Traffic  Traffic
	// TimedOut means ZAP was stopped before it was done.
	TimedOut bool
	// Unreachable means that no target answered.
	Unreachable bool
	// Problems says what else was not tested.
	Problems []string
}

// Run scans the targets with ZAP. Whatever way it returns, ZAP is gone and its
// files are deleted. The error wraps ErrMissing when ZAP is not installed. When
// ctx ends during the scan, all traffic stops at once and Run returns ctx's error
// together with what ZAP had found. When the scan fails after ZAP got its
// targets, the findings it can still give come with the error.
func Run(ctx context.Context, job Job) (*Result, error) {
	if err := job.Validate(); err != nil {
		return nil, err
	}
	if job.Safe {
		job.SubmitForms, job.AllowDestructive = false, false
	}
	install, err := Find(ctx, job.Dir)
	if err != nil {
		return nil, err
	}
	rate, limit := float64(activeRate), activeTime
	if job.Passive {
		limit = passiveTime
	}
	if job.Passive || job.Safe {
		rate = gentleRate
	}
	proxy, err := StartProxy(ctx, ProxyConfig{
		Client: job.Client, Scope: job.Scope, Targets: job.Targets,
		Methods: job.methods(), RatePerSec: rate, AllowDestructive: job.AllowDestructive,
	})
	if err != nil {
		return nil, fmt.Errorf("scan proxy: %w", err)
	}
	defer proxy.Close()

	memory := job.MemoryMB
	if memory == 0 {
		memory = DefaultMemoryMB
	}
	job.logf("starting OWASP ZAP %s (heap limit %d MB)", Version, memory)
	z, err := startProcess(ctx, install, proxy, memory)
	if err != nil {
		return nil, err
	}
	defer z.stop()

	s := &session{Job: job, api: z.api, exited: z.exited, hide: hider(proxy.token, job.Client.PublicIdentity()["User-Agent"])}
	if err := s.introduce(ctx, proxy); err != nil {
		return nil, fmt.Errorf("configure ZAP: %w", err)
	}
	if err := s.verifyProxy(ctx, proxy); err != nil {
		return nil, err
	}
	if err := s.forget(ctx); err != nil {
		return nil, fmt.Errorf("configure ZAP: %w", err)
	}

	if d, ok := ctx.Deadline(); ok {
		left := time.Until(d)
		limit = min(limit, left-min(collectTime, left/5))
	}
	work, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	result, err := s.conclude(ctx, work, s.scan(work), proxy, z.output)
	return result, err
}

// conclude turns the outcome of the scan into the result of Run.
func (s *session) conclude(ctx, work context.Context, err error, proxy *Proxy, output fmt.Stringer) (*Result, error) {
	result := &Result{}
	switch {
	case ctx.Err() != nil:
		// The proxy closed with ctx, so ZAP cannot send anything any more.
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), lateTime)
		defer cancel()
		result.Findings, _ = s.findings(late)
		result.Traffic = proxy.Traffic()
		return result, ctx.Err()
	case err != nil && work.Err() != nil:
		result.TimedOut = true
		_ = s.call(ctx, "spider/action/stopAllScans", nil)
		_ = s.call(ctx, "ascan/action/stopAllScans", nil)
	case err != nil:
		cause := s.explain(err, output)
		// ZAP may still be there to say what it had found until now.
		late, cancel := context.WithTimeout(ctx, lateTime)
		defer cancel()
		result.Findings, _ = s.findings(late)
		result.Traffic = proxy.Traffic()
		return result, cause
	}
	if result.Findings, err = s.findings(ctx); ctx.Err() != nil {
		return result, ctx.Err()
	} else if err != nil {
		result.Traffic = proxy.Traffic()
		return result, s.explain(err, output)
	}
	if len(result.Findings) == maxFindings {
		result.Problems = append(result.Problems, fmt.Sprintf("only the first %d findings are listed", maxFindings))
	}
	t := proxy.Traffic()
	result.Traffic = t
	result.Unreachable = t.Forwarded == 0
	if t.Forwarded > 0 && t.Failed*10 > t.Forwarded+t.Failed {
		result.Problems = append(result.Problems, fmt.Sprintf("%d of %d requests got no answer", t.Failed, t.Forwarded+t.Failed))
	}
	s.logf("OWASP ZAP done: %d requests sent, refused by the scan proxy: %v, %d findings", t.Forwarded+t.Failed, t.Refused, len(result.Findings))
	return result, nil
}

func (j *Job) logf(format string, args ...any) {
	if j.Log != nil {
		fmt.Fprintf(j.Log, "[*] "+format+"\n", args...)
	}
}

// session drives a started ZAP.
type session struct {
	Job
	api    *api
	exited <-chan struct{}
	hide   func([]byte) []byte
}

// hider replaces the proxy's token, which ZAP records as its User-Agent, with the
// User-Agent the target saw. Both work on JSON text.
func hider(token, agent string) func([]byte) []byte {
	quoted, _ := json.Marshal(agent)
	return func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(token), quoted[1:len(quoted)-1]) }
}

func (s *session) call(ctx context.Context, method string, params map[string]string) error {
	return s.api.call(ctx, method, params, nil)
}

// explain names the likely cause of an API error after ZAP is gone.
func (s *session) explain(err error, output fmt.Stringer) error {
	select {
	case <-s.exited:
		return fmt.Errorf("ZAP stopped during the scan, perhaps out of memory: %s", output)
	case <-time.After(time.Second):
		return err
	}
}

// introduce separates ZAP's own requests from those that other programs send
// through its port. ZAP has no target before this is done.
func (s *session) introduce(ctx context.Context, p *Proxy) error {
	if err := s.call(ctx, "network/action/setDefaultUserAgent", map[string]string{"userAgent": p.token}); err != nil {
		return err
	}
	// The scan proxy refuses the others. They must not enter the site tree
	// either: ZAP would request them itself.
	return s.call(ctx, "core/action/excludeFromProxy", map[string]string{"regex": ".*"})
}

// forget empties the site tree, which may hold requests of other programs from
// before introduce. ZAP scans what is in there.
func (s *session) forget(ctx context.Context) error {
	for range 5 {
		var known struct{ Sites []string }
		if err := s.api.call(ctx, "core/view/sites", nil, &known); err != nil {
			return err
		}
		if len(known.Sites) == 0 {
			return nil
		}
		for _, site := range known.Sites {
			if err := s.call(ctx, "core/action/deleteSiteNode", map[string]string{"url": site}); err != nil {
				return err
			}
		}
	}
	return errors.New("ZAP already has other sites than the targets: not scanning with it")
}

// verifyProxy makes ZAP request a host that does not exist and checks that the
// request arrived at the proxy. Until then ZAP has no target.
func (s *session) verifyProxy(ctx context.Context, p *Proxy) error {
	err := s.call(ctx, "core/action/accessUrl", map[string]string{"url": "http://" + p.probe + "/", "followRedirects": "false"})
	if !p.probed.Load() {
		return errors.Join(errors.New("ZAP does not use the scan proxy: not scanning with it"), err)
	}
	return nil
}

func (s *session) scan(ctx context.Context) error {
	if err := s.configure(ctx); err != nil {
		return fmt.Errorf("configure ZAP: %w", err)
	}
	if err := s.explore(ctx); err != nil {
		return err
	}
	if err := s.waitPassive(ctx); err != nil || s.Passive {
		return err
	}
	if err := s.attack(ctx); err != nil {
		return err
	}
	return s.waitPassive(ctx)
}

func (s *session) configure(ctx context.Context) error {
	type step struct {
		method string
		params map[string]string
	}
	one := func(method, name, value string) step { return step{method, map[string]string{name: value}} }
	steps := []step{
		one("context/action/newContext", "contextName", contextName),
		one("pscan/action/disableScanners", "ids", strings.Join(s.passiveOff(), ",")),
		one("spider/action/setOptionMaxDepth", "Integer", strconv.Itoa(spiderDepth)),
		one("spider/action/setOptionMaxChildren", "Integer", strconv.Itoa(spiderChildren)),
		one("spider/action/setOptionThreadCount", "Integer", "2"),
		one("spider/action/setOptionLogoutAvoidance", "Boolean", strconv.FormatBool(!s.AllowDestructive)),
		one("spider/action/setOptionProcessForm", "Boolean", strconv.FormatBool(!s.Passive && !s.Safe)),
		one("spider/action/setOptionPostForm", "Boolean", strconv.FormatBool(s.SubmitForms && !s.Passive)),
	}
	for _, origin := range s.origins() {
		steps = append(steps, step{"context/action/includeInContext", map[string]string{
			"contextName": contextName, "regex": "^" + regexp.QuoteMeta(origin) + "(?:[/?].*)?$",
		}})
	}
	// Protected mode: ZAP itself also refuses to attack outside the context.
	steps = append(steps, one("core/action/setMode", "mode", "protect"))
	if !s.Passive {
		strength := s.Strength
		if strength == "" {
			strength = StrengthMedium
		}
		steps = append(steps,
			step{"ascan/action/addScanPolicy", map[string]string{"scanPolicyName": policyName, "alertThreshold": "MEDIUM", "attackStrength": strength}},
			one("ascan/action/disableAllScanners", "scanPolicyName", policyName),
			step{"ascan/action/enableScanners", map[string]string{"scanPolicyName": policyName, "ids": strings.Join(s.rules(), ",")}},
			one("ascan/action/setOptionThreadPerHost", "Integer", "4"),
		)
	}
	for _, st := range steps {
		if err := s.call(ctx, st.method, st.params); err != nil {
			return err
		}
	}
	return nil
}

// origins returns the scheme://host:port of every target once.
func (s *session) origins() []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range s.Targets {
		u, err := url.Parse(t)
		if err != nil {
			continue
		}
		if o := u.Scheme + "://" + u.Host; !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	return out
}

// explore requests every target and follows links from there.
func (s *session) explore(ctx context.Context) error {
	var wg sync.WaitGroup
	jobs := make(chan string)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				// A failure is counted by the proxy.
				_ = s.call(ctx, "core/action/accessUrl", map[string]string{"url": t, "followRedirects": "false"})
			}
		}()
	}
	for _, t := range s.Targets {
		if ctx.Err() != nil {
			break
		}
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, origin := range s.origins() {
		var started struct{ Scan string }
		// The spider also starts from everything below the URL that is known.
		err := s.api.call(ctx, "spider/action/scan", map[string]string{"url": origin + "/", "recurse": "true", "contextName": contextName}, &started)
		if err != nil {
			return err
		}
		if err := s.waitScan(ctx, "spider/view/status", started.Scan); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) attack(ctx context.Context) error {
	var c struct{ Context struct{ ID string } }
	if err := s.api.call(ctx, "context/view/context", map[string]string{"contextName": contextName}, &c); err != nil {
		return err
	}
	var started struct{ Scan string }
	err := s.api.call(ctx, "ascan/action/scan", map[string]string{"contextId": c.Context.ID, "recurse": "true", "scanPolicyName": policyName}, &started)
	if err != nil {
		return err
	}
	return s.waitScan(ctx, "ascan/view/status", started.Scan)
}

// waitScan waits until the scan's status, a percentage, is 100.
func (s *session) waitScan(ctx context.Context, view, id string) error {
	return s.poll(ctx, func() (bool, error) {
		var got struct{ Status string }
		err := s.api.call(ctx, view, map[string]string{"scanId": id}, &got)
		return got.Status == "100", err
	})
}

func (s *session) waitPassive(ctx context.Context) error {
	return s.poll(ctx, func() (bool, error) {
		var got struct{ RecordsToScan string }
		err := s.api.call(ctx, "pscan/view/recordsToScan", nil, &got)
		return got.RecordsToScan == "0", err
	})
}

func (s *session) poll(ctx context.Context, done func() (bool, error)) error {
	for {
		if ok, err := done(); ok || err != nil {
			return err
		}
		select {
		case <-time.After(time.Second):
		case <-s.exited:
			return errors.New("ZAP stopped")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// findings reads the alerts. Of several alerts for one bug (an attack repeated
// with other values) the exchange is fetched only for the first.
func (s *session) findings(ctx context.Context) (core.Findings, error) {
	var out core.Findings
	seen := map[string]bool{}
	for start := 0; ; start += alertPage {
		var page struct{ Alerts []json.RawMessage }
		err := s.api.call(ctx, "alert/view/alerts", map[string]string{"start": strconv.Itoa(start), "count": strconv.Itoa(alertPage)}, &page)
		if err != nil {
			return out, err
		}
		for _, raw := range page.Alerts {
			var a alert
			if err := json.Unmarshal(s.hide(raw), &a); err != nil {
				return out, fmt.Errorf("ZAP alert: %w", err)
			}
			f := a.finding()
			if f == nil {
				continue
			}
			u, err := url.Parse(f.URL)
			if err != nil {
				continue
			}
			key := strings.Join([]string{a.AlertRef, a.PluginID, u.Scheme, u.Host, u.Path, f.Parameter, f.Title}, "\n")
			if seen[key] {
				continue
			}
			seen[key] = true
			var answer struct{ Message json.RawMessage }
			var m message
			err = s.api.call(ctx, "core/view/message", map[string]string{"id": a.MessageID}, &answer)
			if err == nil && json.Unmarshal(s.hide(answer.Message), &m) == nil {
				m.attach(f)
			}
			out = append(out, f)
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			if len(out) == maxFindings {
				return out, nil
			}
		}
		if len(page.Alerts) < alertPage {
			return out, nil
		}
	}
}
