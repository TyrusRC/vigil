package scanner

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/crawl"
	"github.com/TyrusRC/vigil/internal/discovery/spa"
	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

// httpFetcher adapts the scanner's HTTP client to crawl.Fetcher, returning a
// body only for HTML responses so the state-aware crawler ignores assets.
type httpFetcher struct {
	client *vigilhttp.Client
}

func (h *httpFetcher) Fetch(ctx context.Context, url string) (string, error) {
	resp, err := h.client.Get(ctx, url)
	if err != nil || resp == nil {
		return "", err
	}
	if !strings.Contains(strings.ToLower(resp.ContentType), "text/html") {
		return "", nil
	}
	return resp.Body, nil
}

// httpPostFetcher adapts the scanner's HTTP client to crawl.PostFetcher for
// form submissions during crawling.
type httpPostFetcher struct {
	client *vigilhttp.Client
}

func (h *httpPostFetcher) Post(ctx interface{}, rawURL, contentType, body string) (string, error) {
	c, _ := ctx.(context.Context)
	if c == nil {
		c = context.Background()
	}
	req := &vigilhttp.Request{
		Method:      "POST",
		URL:         rawURL,
		Body:        body,
		ContentType: contentType,
		Headers:     map[string]string{"Content-Type": contentType},
	}
	resp, err := h.client.Do(c, req)
	if err != nil || resp == nil {
		return "", err
	}
	return resp.Body, nil
}

// stateCrawlURLs runs the state-aware HTTP crawler from seed and returns the
// endpoints it discovered. When scanClient is non-nil it is used for all
// fetches so the crawl inherits the scan's proxy, auth, and headers.
func (s *InternalScanner) stateCrawlURLs(ctx context.Context, seed string, scanClient *vigilhttp.Client) []string {
	client := scanClient
	if client == nil {
		client = s.client
	}
	if client == nil {
		return nil
	}
	cr := &crawl.Crawler{
		Fetcher:      &httpFetcher{client: client},
		SameHostOnly: true,
		MaxRequests:  s.config.CrawlMaxPages,
		SubmitForms:  s.config.SubmitForms,
	}
	if s.config.SubmitForms {
		cr.FormPostFetcher = &httpPostFetcher{client: client}
	}
	return cr.Crawl(ctx, []string{seed}).Endpoints
}

// CrawlURLs drives the headless browser to discover same-origin routes
// reachable from seedURL. It returns nil (no error) when SPA crawling is
// disabled or no headless pool is available, so callers can invoke it
// unconditionally and degrade gracefully without Chrome.
func (s *InternalScanner) CrawlURLs(ctx context.Context, seedURL string) ([]string, error) {
	if s.config == nil || !s.config.EnableSPACrawl || s.headlessPool == nil {
		return nil, nil
	}
	crawler := spa.NewCrawler(s.headlessPool)
	return crawler.Crawl(ctx, seedURL, spa.CrawlOptions{
		MaxDepth:       s.config.CrawlMaxDepth,
		MaxPages:       s.config.CrawlMaxPages,
		SameOriginOnly: true,
	})
}

// expandWithCrawl crawls each seed (when SPA crawling is enabled) and returns
// the seed targets plus any newly discovered same-origin URLs. When crawling
// is disabled or unavailable it returns the seeds unchanged. Crawl errors are
// passed to onError and do not abort the scan.
func expandWithCrawl(ctx context.Context, s *InternalScanner, seeds []*core.Target, verbose bool, onError func(seed string, err error)) []*core.Target {
	if s == nil || s.config == nil {
		return seeds
	}
	var discovered []string

	// SPA crawl (headless) — requires a browser pool.
	if s.config.EnableSPACrawl && s.headlessPool != nil {
		for _, seed := range seeds {
			urls, err := s.CrawlURLs(ctx, seed.URL())
			if err != nil {
				onError(seed.URL(), err)
				continue
			}
			discovered = append(discovered, urls...)
		}
	}

	// State-aware HTTP crawl — no browser needed. Uses the scanner's
	// shared client (expandWithCrawl runs before per-target scan config
	// is applied; the shared client already carries global proxy/headers).
	if s.config.EnableStateCrawl {
		for _, seed := range seeds {
			discovered = append(discovered, s.stateCrawlURLs(ctx, seed.URL(), nil)...)
		}
	}

	// A crawl also returns links and form actions it did not request, such as a
	// logout form. They are not pages to scan.
	discovered = slices.DeleteFunc(discovered, func(u string) bool { return !s.config.Scope.InScope(u) })
	if len(discovered) == 0 {
		return seeds
	}
	merged := mergeDiscoveredTargets(seeds, discovered)
	if verbose && len(merged) > len(seeds) {
		fmt.Fprintf(os.Stderr, "[*] Crawl discovered %d additional URL(s)\n", len(merged)-len(seeds))
	}
	return merged
}

// mergeDiscoveredTargets returns the seed targets plus any discovered URLs
// not already present, deduplicated by URL string. Discovered URLs that fail
// to parse as targets are skipped. Seed order is preserved; new URLs are
// appended in discovery order.
func mergeDiscoveredTargets(seeds []*core.Target, discovered []string) []*core.Target {
	seen := make(map[string]bool, len(seeds))
	out := make([]*core.Target, 0, len(seeds)+len(discovered))
	for _, t := range seeds {
		if t == nil || seen[t.URL()] {
			continue
		}
		seen[t.URL()] = true
		out = append(out, t)
	}
	for _, raw := range discovered {
		if seen[raw] {
			continue
		}
		t, err := core.NewTarget(raw)
		if err != nil {
			continue
		}
		if seen[t.URL()] {
			continue
		}
		seen[raw] = true
		seen[t.URL()] = true
		out = append(out, t)
	}
	return out
}
