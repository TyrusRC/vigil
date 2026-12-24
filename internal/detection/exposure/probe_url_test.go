package exposure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	internalhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/payloads/exposure"
)

// A page that answers 200 to anything and echoes the request: a probe appended
// after the query string only changes a parameter value, so it "exists".
func TestDetector_QueryTargetSoft200NoFindings(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		w.Write([]byte("<html><body>Results for " + r.URL.String() + "</body></html>"))
	}))
	defer server.Close()

	result, err := New(internalhttp.NewClient()).Detect(context.Background(), server.URL+"/search?q=a",
		DetectOptions{Categories: []exposure.Category{exposure.CategoryWebShell}, ContinueOnHit: true})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	for _, f := range result.Findings {
		t.Errorf("false positive: %s", f.URL)
	}
	for _, q := range queries {
		if q != "" {
			t.Fatalf("probe carried a query: %q", q)
		}
	}
}

func TestDetector_ProbesDirectoryOfTarget(t *testing.T) {
	for target, want := range map[string]string{
		"":                        "/info.php",
		"/app/":                   "/app/info.php",
		"/app?x=1":                "/app/info.php",
		"/app/index.php?page=a/b": "/app/info.php",
		"/app#top":                "/app/info.php",
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != want || r.URL.RawQuery != "" {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte("<html>PHP Version 8.3 phpinfo()</html>"))
		}))

		result, err := New(internalhttp.NewClient()).Detect(context.Background(), server.URL+target,
			DetectOptions{Categories: []exposure.Category{exposure.CategoryDebug}, ContinueOnHit: true})
		server.Close()
		if err != nil {
			t.Fatalf("Detect failed: %v", err)
		}
		if len(result.Findings) != 1 || !strings.HasSuffix(result.Findings[0].URL, want) {
			t.Errorf("target %q: want one finding at %s, got %d", target, want, len(result.Findings))
		}
	}
}
