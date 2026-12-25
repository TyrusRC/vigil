package nucleirun

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunSignedTemplatesOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const signed = "testdata/bundle/http/exposures/amazon-docker-config.yaml"
	data, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unsigned, _, _ := strings.Cut(string(data), "# digest:")
	write("signed.yaml", string(data))
	write("tampered.yaml", strings.NewReplacer("amazon-docker-config", "tampered", "Dockerrun.aws.json", "other").Replace(string(data)))
	write("unsigned.yaml", strings.Replace(unsigned, "amazon-docker-config", "unsigned", 1))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/Dockerrun.aws.json" {
			t.Errorf("request from a template that must not run: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"AWSEBDockerrunVersion":2,"containerDefinitions":[]}`))
	}))
	defer srv.Close()

	selection, err := Filter{Protocol: "http"}.Select([]string{root})
	if err != nil || len(selection.Templates) != 3 {
		t.Fatalf("selected %v, %v", selection, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var results bytes.Buffer
	errorLog := filepath.Join(t.TempDir(), "errors.jsonl")
	summary, err := Run(ctx, Options{
		Targets: []string{srv.URL, "http://127.0.0.1:1"}, Root: root, Selection: selection,
		Results: &results, ErrorLog: errorLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Loaded != 1 || len(summary.Rejected) != 2 || summary.Matches != 1 {
		t.Fatalf("summary %+v", summary)
	}
	var match map[string]any
	if err := json.Unmarshal(results.Bytes(), &match); err != nil {
		t.Fatalf("%v: %s", err, results.String())
	}
	if match["template-id"] != "amazon-docker-config" || match["template"] != "signed.yaml" ||
		match["matched-at"] != srv.URL+"/Dockerrun.aws.json" || match["type"] != "http" {
		t.Errorf("result %v", match)
	}
	if match["request"] != nil || match["response"] != nil {
		t.Error("request and response must not be written")
	}
	log, err := os.ReadFile(errorLog)
	if err != nil || !strings.Contains(string(log), "127.0.0.1:1") {
		t.Errorf("error log %q, %v", log, err)
	}
}

// The proxy stands in for every server, so nothing leaves the machine.
func TestRunProxyAndDeniedHosts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Host)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer proxy.Close()

	selection, err := Filter{Protocol: "http"}.Select([]string{"testdata/bundle"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := Run(ctx, Options{
		Targets: []string{"http://target.invalid"}, Root: "testdata/bundle", Selection: selection,
		Proxy: proxy.URL, Results: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "target.invalid" {
		t.Errorf("requests through the proxy: %v", seen)
	}
}

func TestRunDeniedHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("a denied host was requested: %s", r.URL)
	}))
	defer srv.Close()
	selection, err := Filter{Protocol: "http"}.Select([]string{"testdata/bundle"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := Run(ctx, Options{
		Targets: []string{srv.URL}, Root: "testdata/bundle", Selection: selection,
		DenyHosts: []string{"127.0.0.0/8"}, Results: io.Discard,
	}); err != nil {
		t.Fatal(err)
	}
}
