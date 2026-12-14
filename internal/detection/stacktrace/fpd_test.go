package stacktrace

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

func TestDetectFromBaseline_FlagsFullPathDisclosure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.RawQuery == "" && !strings.Contains(r.URL.Path, "..") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Welcome</body></html>`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<br />\n<b>Warning</b>:  include(/does/not/exist.php): failed to open stream: ` +
			`No such file or directory in <b>/var/www/html/vulnerabilities/fi/index.php</b> on line <b>45</b><br />\n`))
	}))
	defer srv.Close()

	det := New(vigilhttp.NewClient())
	res, err := det.DetectFromBaseline(context.Background(), srv.URL+"/", DetectOptions{})
	if err != nil {
		t.Fatalf("DetectFromBaseline: %v", err)
	}
	if !res.Vulnerable || len(res.Findings) == 0 {
		t.Fatal("expected a Full Path Disclosure finding")
	}
	if res.Findings[0].Type != "Full Path Disclosure" {
		t.Fatalf("got finding type %q", res.Findings[0].Type)
	}
	if res.Findings[0].Severity != "low" {
		t.Fatalf("expected low severity, got %q", res.Findings[0].Severity)
	}
}

// A generic PHP fatal-error trace (":42" style, not "on line N") must still
// be classified as the broader "PHP" framework, not FPD.
func TestDetectFromBaseline_GenericPHPStackIsNotFPD(t *testing.T) {
	srv := httptest.NewServer(vulnHandler(phpStack))
	defer srv.Close()

	det := New(vigilhttp.NewClient())
	res, err := det.DetectFromBaseline(context.Background(), srv.URL+"/", DetectOptions{})
	if err != nil {
		t.Fatalf("DetectFromBaseline: %v", err)
	}
	for _, f := range res.Findings {
		if f.Type == "Full Path Disclosure" {
			t.Fatalf("generic PHP stack trace was misclassified as Full Path Disclosure: %+v", f)
		}
	}
}
