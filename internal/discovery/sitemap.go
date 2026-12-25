package discovery

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/TyrusRC/vigil/internal/http"
)

const maxSitemaps = 10

var sitemapLoc = regexp.MustCompile(`(?is)<loc>\s*(.*?)\s*</loc>`)

// SitemapURLs returns up to max same-host page URLs listed in the target's
// sitemaps: /sitemap.xml, those robots.txt names, and one level of sitemap
// index.
func SitemapURLs(ctx context.Context, client *http.Client, targetURL string, max int) []string {
	root, ok := hostRootURL(targetURL, "")
	if !ok || client == nil || max <= 0 {
		return nil
	}
	base, _ := url.Parse(root)
	sameHost := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.Host == base.Host && (u.Scheme == "http" || u.Scheme == "https")
	}

	queue := []string{root + "/sitemap.xml"}
	if resp, err := client.Get(ctx, root+"/robots.txt"); err == nil && resp.StatusCode == 200 {
		for _, line := range strings.Split(resp.Body, "\n") {
			key, value, found := strings.Cut(strings.TrimSpace(line), ":")
			if found && strings.EqualFold(key, "sitemap") {
				queue = append(queue, strings.TrimSpace(value))
			}
		}
	}

	seen := map[string]bool{}
	var out []string
	for i, fetched := 0, 0; i < len(queue) && fetched < maxSitemaps && ctx.Err() == nil; i++ {
		if seen[queue[i]] || !sameHost(queue[i]) {
			continue
		}
		seen[queue[i]] = true
		fetched++
		resp, err := client.Get(ctx, queue[i])
		if err != nil || resp.StatusCode != 200 {
			continue
		}
		isIndex := strings.Contains(resp.Body, "<sitemapindex")
		for _, m := range sitemapLoc.FindAllStringSubmatch(resp.Body, -1) {
			loc := html.UnescapeString(m[1])
			switch {
			case isIndex:
				queue = append(queue, loc)
			case sameHost(loc) && !seen[loc] && len(out) < max:
				seen[loc] = true
				out = append(out, loc)
			}
		}
	}
	return out
}
