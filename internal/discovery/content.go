package discovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"path"
	"strings"

	"github.com/TyrusRC/vigil/internal/detection/analysis"
	"github.com/TyrusRC/vigil/internal/http"
)

// Content discovery: request a list of likely paths below a seed URL and keep
// the ones that exist. It only sends GETs, through the caller's client, so
// scope and rate limit apply to every request.

// contentWords is vigil's own list of common directory and file names. Paths
// with a dedicated detector (admin, debug, secrets) are left to that detector.
var contentWords = strings.Fields(`
about account accounts ajax api api/v1 api/v2 app apps archive articles assets
auth backup backups beta bin blog cache cart catalog cgi-bin checkout client
common config contact content core css customer dashboard data db demo dev
docs download downloads edit error errors export faq feed files fonts forgot
forum gallery help home images img import inc include includes info install js
lib libs login logs mail media members mobile modules news old orders pages
panel partner payment payments php plugins portal post posts preview print
private products profile public register report reports reset resources rest
scripts search secure service services settings setup shop signin signup site
sites source src staging static stats status store support system temp template
templates test testing tests themes tmp tools upload uploads user users v1 v2
vendor web webhook webhooks wp-admin wp-content wp-includes
index.php index.html index.jsp index.aspx default.aspx home.php login.php
login.jsp login.aspx admin.php search.php upload.php download.php view.php
page.php news.php product.php profile.php register.php contact.php config.php
info.php phpinfo.php test.php api.php ajax.php file.php redirect.php
robots.txt sitemap.xml crossdomain.xml readme.txt readme.md changelog.txt
CHANGELOG.md version.txt backup.zip backup.tar.gz site.zip www.zip error.log
access.log debug.log
`)

const (
	defaultContentDepth = 2
	defaultContentFound = 50
	maxContentDirs      = 10
	softNotFoundAlike   = 0.9
)

// ContentOptions configures DiscoverContent. Zero values use the defaults.
type ContentOptions struct {
	// Words replaces the built-in list. Entries are relative paths.
	Words []string
	// MaxDepth is how many directory levels are listed (1 = the seed only).
	MaxDepth int
	// MaxFound caps the URLs returned.
	MaxFound int
	// InScope, when set, must accept a URL before it is requested.
	InScope func(string) bool
}

type notFoundShape struct {
	status int
	body   string
	failed bool
}

// DiscoverContent returns the URLs below seedURL's directory that exist: those
// answering 2xx, 401 or 403 with something other than what the server returns
// for a path that cannot exist.
func DiscoverContent(ctx context.Context, client *http.Client, seedURL string, opts ContentOptions) []string {
	words := opts.Words
	if len(words) == 0 {
		words = contentWords
	}
	depth := opts.MaxDepth
	if depth <= 0 {
		depth = defaultContentDepth
	}
	maxFound := opts.MaxFound
	if maxFound <= 0 {
		maxFound = defaultContentFound
	}
	base, err := url.Parse(seedURL)
	if err != nil || base.Host == "" || client == nil {
		return nil
	}
	// Start in the seed's directory.
	dir := base.Path
	if !strings.HasSuffix(dir, "/") {
		dir = dir[:strings.LastIndex(dir, "/")+1]
	}
	if dir == "" {
		dir = "/"
	}

	type level struct {
		dir   string
		depth int
	}
	queue := []level{{dir, 1}}
	var found []string
	for i := 0; i < len(queue) && i < maxContentDirs; i++ {
		cur := queue[i]
		// One "not found" shape per extension: servers often answer
		// differently for /x, /x.php and /x.txt.
		shapes := map[string]notFoundShape{}
		for _, word := range words {
			if ctx.Err() != nil || len(found) >= maxFound {
				return found
			}
			word = strings.TrimPrefix(strings.TrimSpace(word), "/")
			if word == "" || strings.HasPrefix(word, "#") || strings.Contains(word, "..") {
				continue
			}
			ext := path.Ext(word)
			shape, ok := shapes[ext]
			if !ok {
				shape = probeNotFound(ctx, client, base, cur.dir, ext, opts.InScope)
				shapes[ext] = shape
			}
			if shape.failed {
				continue // cannot tell a hit from a miss
			}
			target, resp := getPath(ctx, client, base, cur.dir+word, opts.InScope)
			if resp == nil || !existsStatus(resp.StatusCode) {
				continue
			}
			if resp.StatusCode == shape.status &&
				analysis.ResponseSimilarity(normalizeNotFound(resp.Body, word), shape.body) >= softNotFoundAlike {
				continue
			}
			found = append(found, target)
			if ext == "" && cur.depth < depth {
				queue = append(queue, level{cur.dir + strings.TrimSuffix(word, "/") + "/", cur.depth + 1})
			}
		}
	}
	return found
}

func existsStatus(code int) bool {
	return (code >= 200 && code < 300) || code == 401 || code == 403
}

func getPath(ctx context.Context, client *http.Client, base *url.URL, p string, inScope func(string) bool) (string, *http.Response) {
	u := url.URL{Scheme: base.Scheme, Host: base.Host, Path: p}
	target := u.String()
	if inScope != nil && !inScope(target) {
		return target, nil
	}
	resp, err := client.Get(ctx, target)
	if err != nil {
		return target, nil
	}
	return target, resp
}

func probeNotFound(ctx context.Context, client *http.Client, base *url.URL, dir, ext string, inScope func(string) bool) notFoundShape {
	var b [8]byte
	_, _ = rand.Read(b[:])
	name := "vg-" + hex.EncodeToString(b[:]) + ext
	_, resp := getPath(ctx, client, base, dir+name, inScope)
	if resp == nil || resp.StatusCode == 429 || resp.StatusCode >= 500 {
		return notFoundShape{failed: true}
	}
	return notFoundShape{status: resp.StatusCode, body: normalizeNotFound(resp.Body, name)}
}

// normalizeNotFound removes what differs between two "not found" pages: the
// requested name and dynamic content.
func normalizeNotFound(body, name string) string {
	return analysis.StripDynamicContent(strings.ReplaceAll(body, name, ""))
}
