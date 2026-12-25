package discovery

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/TyrusRC/vigil/internal/http"
)

// DefaultArchiveIndexURL is the Wayback Machine's CDX search endpoint.
const DefaultArchiveIndexURL = "https://web.archive.org/cdx/search/cdx"

const (
	defaultArchiveFound = 100
	archiveFetchLimit   = 5000
)

var staticExtensions = map[string]bool{
	".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
	".webp": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".mp4": true, ".mp3": true, ".pdf": true,
}

// ArchiveURLs returns URLs an archive index has recorded for seedURL's host,
// rebuilt on the seed's origin. One URL is kept per path and set of parameter
// names, and every parameter value is replaced with "1": an archived value may
// be a stranger's token, or ask the application to change something.
//
// The host name is sent to indexURL, a third party.
func ArchiveURLs(ctx context.Context, client *http.Client, indexURL, seedURL string, maxFound int) ([]string, error) {
	seed, err := url.Parse(seedURL)
	if err != nil || seed.Hostname() == "" {
		return nil, fmt.Errorf("archive URLs: invalid seed %q", seedURL)
	}
	if indexURL == "" {
		indexURL = DefaultArchiveIndexURL
	}
	if maxFound <= 0 {
		maxFound = defaultArchiveFound
	}
	q := url.Values{
		"url":      {seed.Hostname() + "/*"},
		"output":   {"text"},
		"fl":       {"original"},
		"collapse": {"urlkey"},
		"limit":    {strconv.Itoa(archiveFetchLimit)},
	}
	resp, err := client.Get(ctx, indexURL+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("archive index: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("archive index answered %d", resp.StatusCode)
	}

	seen := map[string]bool{}
	var out []string
	lines := bufio.NewScanner(strings.NewReader(resp.Body))
	for lines.Scan() && len(out) < maxFound {
		u, err := url.Parse(strings.TrimSpace(lines.Text()))
		if err != nil || !strings.EqualFold(u.Hostname(), seed.Hostname()) {
			continue
		}
		if u.Path == "" || staticExtensions[strings.ToLower(path.Ext(u.Path))] {
			continue
		}
		values := u.Query()
		names := make([]string, 0, len(values))
		for name := range values {
			names = append(names, name)
			values.Set(name, "1")
		}
		sort.Strings(names)
		key := u.Path + "?" + strings.Join(names, "&")
		if seen[key] {
			continue
		}
		seen[key] = true
		rebuilt := url.URL{Scheme: seed.Scheme, Host: seed.Host, Path: u.Path, RawQuery: values.Encode()}
		out = append(out, rebuilt.String())
	}
	return out, nil
}
