package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

func TestDiscoverContent(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			posts.Add(1)
		}
		switch r.URL.Path {
		case "/api":
			fmt.Fprint(w, "api root: versions and resources listed here")
		case "/api/users":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "forbidden")
		default:
			// Soft 404: status 200 and the path echoed back.
			fmt.Fprintf(w, "<h1>Sorry, nothing at %s was found on this site</h1>", r.URL.Path)
		}
	}))
	defer srv.Close()

	got := DiscoverContent(context.Background(), vigilhttp.NewClient(), srv.URL+"/", ContentOptions{
		Words:   []string{"api", "users", "missing", "nothing.php", "secret"},
		InScope: func(u string) bool { return !strings.HasSuffix(u, "/secret") },
	})
	want := []string{srv.URL + "/api", srv.URL + "/api/users"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if posts.Load() != 0 {
		t.Fatal("content discovery must only send GET")
	}
}

func TestArchiveURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdx/search/cdx":
			fmt.Fprint(w, "http://app.test:80/item?id=7&token=abc\n"+
				"https://app.test/item?token=zzz&id=9\n"+
				"http://app.test/logo.png\n"+
				"http://other.test/x?a=1\n")
		case "/collinfo.json":
			fmt.Fprint(w, `[{"id":"CC-MAIN-2026-01"}]`)
		case "/CC-MAIN-2026-01-index":
			fmt.Fprintln(w, `{"url": "http://app.test/about"}`)
		case "/api/v1/indicators/hostname/app.test/url_list":
			fmt.Fprint(w, `{"url_list":[{"url":"http://app.test/otx?u=http://evil.test/"},{"url":"http://app.test.evil.test/"}]}`)
		default:
			w.WriteHeader(http.StatusTooManyRequests) // urlscan refuses
		}
	}))
	defer srv.Close()
	endpoints := map[string]string{"wayback": srv.URL, "commoncrawl": srv.URL, "otx": srv.URL, "urlscan": srv.URL}

	got, failed, err := ArchiveURLs(context.Background(), vigilhttp.NewClient(), "http://app.test:8080/", ArchiveOptions{Endpoints: endpoints})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"http://app.test:8080/about", "http://app.test:8080/item?id=1&token=1", "http://app.test:8080/otx?u=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(failed) != 1 || !strings.Contains(failed[0].Error(), "urlscan") {
		t.Fatalf("failed = %v", failed)
	}

	got, _, err = ArchiveURLs(context.Background(), vigilhttp.NewClient(), "http://app.test/", ArchiveOptions{Endpoints: endpoints, MaxFound: 1})
	if err != nil || len(got) != 1 {
		t.Fatalf("cap: got %v, %v", got, err)
	}
	_, _, err = ArchiveURLs(context.Background(), vigilhttp.NewClient(), "http://app.test/", ArchiveOptions{Endpoints: endpoints, Sources: []string{"urlscan"}})
	if err == nil {
		t.Fatal("want an error when no source answers")
	}
	if CheckArchiveSources([]string{"wayback", "nope"}) == nil {
		t.Fatal("unknown source accepted")
	}
}

func TestSitemapURLs(t *testing.T) {
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/index.xml\nSitemap: http://elsewhere.test/s.xml\n", base)
		case "/index.xml":
			fmt.Fprintf(w, "<sitemapindex><sitemap><loc>%s/pages.xml</loc></sitemap></sitemapindex>", base)
		case "/pages.xml":
			fmt.Fprintf(w, "<urlset><url><loc>%s/a?x=1&amp;y=2</loc></url><url><loc>http://elsewhere.test/b</loc></url></urlset>", base)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	base = srv.URL

	got := SitemapURLs(context.Background(), vigilhttp.NewClient(), srv.URL+"/", 10)
	if want := []string{srv.URL + "/a?x=1&y=2"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDiscoverQueryFindsHiddenParameters(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		q := r.URL.Query()
		fmt.Fprint(w, "page ", q.Get("q"))
		if q.Has("debug") { // changes the page without reflecting
			fmt.Fprint(w, strings.Repeat(" trace", 20))
		}
		if q.Has("coupon") { // only in the extended list
			fmt.Fprint(w, q.Get("coupon"))
		}
	}))
	defer srv.Close()

	r := NewReflectedParamDiscoverer().WithClient(vigilhttp.NewClient())
	var names []string
	for _, p := range r.discoverQuery(context.Background(), srv.URL+"/") {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	if want := []string{"coupon", "debug", "q"}; !slices.Equal(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
	if n := requests.Load(); n > 80 {
		t.Fatalf("%d requests; names must be batched", n)
	}
}

func TestDiscoverQueryIgnoresEcho(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RawQuery, strings.Repeat("x", int(n.Add(1))*20))
	}))
	defer srv.Close()

	r := NewReflectedParamDiscoverer().WithClient(vigilhttp.NewClient())
	if got := r.discoverQuery(context.Background(), srv.URL+"/"); len(got) != 0 {
		t.Fatalf("an echoing, unstable server yields nothing, got %d", len(got))
	}
}
