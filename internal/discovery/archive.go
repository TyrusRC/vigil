package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TyrusRC/vigil/internal/http"
)

const (
	defaultArchiveFound = 100
	archiveFetchLimit   = 5000
)

var staticExtensions = map[string]bool{
	".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
	".webp": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".mp4": true, ".mp3": true, ".pdf": true,
}

// Public archive services that need no API key.
var archiveSources = []struct {
	name, base string
	fetch      func(ctx context.Context, client *http.Client, base, host string) ([]string, error)
}{
	{"wayback", "https://web.archive.org", fetchWayback},
	{"commoncrawl", "https://index.commoncrawl.org", fetchCommonCrawl},
	{"otx", "https://otx.alienvault.com", fetchOTX},
	{"urlscan", "https://urlscan.io", fetchURLScan},
}

// ArchiveOptions configures ArchiveURLs. Zero values use every source at its
// public address.
type ArchiveOptions struct {
	// Sources names the services to ask; empty means all.
	Sources []string
	// Endpoints replaces the base URL of a service, by name.
	Endpoints map[string]string
	// MaxFound caps the URLs returned.
	MaxFound int
}

// CheckArchiveSources rejects names ArchiveURLs does not know.
func CheckArchiveSources(names []string) error {
	for _, n := range names {
		known := false
		for _, s := range archiveSources {
			known = known || s.name == n
		}
		if !known {
			return fmt.Errorf("unknown archive source %q (wayback, commoncrawl, otx, urlscan)", n)
		}
	}
	return nil
}

// ArchiveURLs returns URLs public archives have recorded for seedURL's host,
// rebuilt on the seed's origin. One URL is kept per path and set of parameter
// names, and every parameter value is replaced with "1": an archived value may
// be a stranger's token, or ask the application to change something.
//
// failed lists the services that did not answer; err is set only when none did.
// The host name is sent to every service asked, all third parties.
func ArchiveURLs(ctx context.Context, client *http.Client, seedURL string, opts ArchiveOptions) (urls []string, failed []error, err error) {
	seed, perr := url.Parse(seedURL)
	if perr != nil || seed.Hostname() == "" {
		return nil, nil, fmt.Errorf("archive URLs: invalid seed %q", seedURL)
	}
	maxFound := opts.MaxFound
	if maxFound <= 0 {
		maxFound = defaultArchiveFound
	}
	var perSource [][]string
	answered := false
	for _, source := range archiveSources {
		if len(opts.Sources) > 0 && !slices.Contains(opts.Sources, source.name) {
			continue
		}
		base := source.base
		if override := opts.Endpoints[source.name]; override != "" {
			base = strings.TrimRight(override, "/")
		}
		raw, ferr := source.fetch(ctx, client, base, seed.Hostname())
		if ferr != nil {
			failed = append(failed, fmt.Errorf("archive source %s: %w", source.name, ferr))
			continue
		}
		answered = true
		perSource = append(perSource, raw)
	}
	if !answered {
		return nil, failed, fmt.Errorf("archive URLs: no source answered")
	}

	// Take from the sources in turn, so one large answer does not use the cap.
	seen := map[string]bool{}
	for i, more := 0, true; more && len(urls) < maxFound; i++ {
		more = false
		for _, raw := range perSource {
			if i >= len(raw) || len(urls) >= maxFound {
				continue
			}
			more = true
			if rebuilt, key, ok := rebuildArchived(seed, raw[i]); ok && !seen[key] {
				seen[key] = true
				urls = append(urls, rebuilt)
			}
		}
	}
	return urls, failed, nil
}

// rebuildArchived turns an archived URL into one on the seed's origin, with
// neutral parameter values. It refuses other hosts and static files.
func rebuildArchived(seed *url.URL, raw string) (rebuilt, key string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Hostname(), seed.Hostname()) {
		return "", "", false
	}
	if u.Path == "" || staticExtensions[strings.ToLower(path.Ext(u.Path))] {
		return "", "", false
	}
	values := u.Query()
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
		values.Set(name, "1")
	}
	sort.Strings(names)
	out := url.URL{Scheme: seed.Scheme, Host: seed.Host, Path: u.Path, RawQuery: values.Encode()}
	return out.String(), u.Path + "?" + strings.Join(names, "&"), true
}

// archiveGet returns the body of a 200 answer. A 404 means "nothing recorded".
func archiveGet(ctx context.Context, client *http.Client, address string) (string, error) {
	resp, err := client.Get(ctx, address)
	if err != nil {
		return "", err
	}
	switch resp.StatusCode {
	case 200:
		return resp.Body, nil
	case 404:
		return "", nil
	}
	return "", fmt.Errorf("answered %d", resp.StatusCode)
}

// lines returns at most archiveFetchLimit lines of body.
func bodyLines(body string) []string {
	var out []string
	scan := bufio.NewScanner(strings.NewReader(body))
	for scan.Scan() && len(out) < archiveFetchLimit {
		out = append(out, scan.Text())
	}
	return out
}

func fetchWayback(ctx context.Context, client *http.Client, base, host string) ([]string, error) {
	q := url.Values{
		"url": {host + "/*"}, "output": {"text"}, "fl": {"original"},
		"collapse": {"urlkey"}, "limit": {strconv.Itoa(archiveFetchLimit)},
	}
	body, err := archiveGet(ctx, client, base+"/cdx/search/cdx?"+q.Encode())
	return bodyLines(body), err
}

// fetchCommonCrawl asks the newest Common Crawl index.
func fetchCommonCrawl(ctx context.Context, client *http.Client, base, host string) ([]string, error) {
	body, err := archiveGet(ctx, client, base+"/collinfo.json")
	if err != nil {
		return nil, err
	}
	var indexes []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &indexes); err != nil || len(indexes) == 0 {
		return nil, fmt.Errorf("no index list")
	}
	q := url.Values{"url": {host + "/*"}, "output": {"json"}, "fl": {"url"}, "limit": {strconv.Itoa(archiveFetchLimit)}}
	body, err = archiveGet(ctx, client, base+"/"+url.PathEscape(indexes[0].ID)+"-index?"+q.Encode())
	var out []string
	for _, line := range bodyLines(body) {
		var record struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.URL != "" {
			out = append(out, record.URL)
		}
	}
	return out, err
}

func fetchOTX(ctx context.Context, client *http.Client, base, host string) ([]string, error) {
	body, err := archiveGet(ctx, client, base+"/api/v1/indicators/hostname/"+url.PathEscape(host)+"/url_list?limit=500&page=1")
	if err != nil || body == "" {
		return nil, err
	}
	var answer struct {
		URLList []struct {
			URL string `json:"url"`
		} `json:"url_list"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, fmt.Errorf("unreadable answer: %w", err)
	}
	out := make([]string, 0, len(answer.URLList))
	for _, entry := range answer.URLList {
		out = append(out, entry.URL)
	}
	return out, nil
}

func fetchURLScan(ctx context.Context, client *http.Client, base, host string) ([]string, error) {
	q := url.Values{"q": {"page.domain:" + host}, "size": {"100"}}
	body, err := archiveGet(ctx, client, base+"/api/v1/search/?"+q.Encode())
	if err != nil || body == "" {
		return nil, err
	}
	var answer struct {
		Results []struct {
			Page struct {
				URL string `json:"url"`
			} `json:"page"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return nil, fmt.Errorf("unreadable answer: %w", err)
	}
	out := make([]string, 0, len(answer.Results))
	for _, r := range answer.Results {
		out = append(out, r.Page.URL)
	}
	return out, nil
}
