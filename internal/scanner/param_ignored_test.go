package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
	vighttp "github.com/TyrusRC/vigil/internal/http"
)

func ignoredFor(t *testing.T, h http.HandlerFunc) bool {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	param := core.Parameter{Name: "id", Location: core.ParamLocationQuery, Value: "1"}
	client := vighttp.NewClient().ForParam(param)
	s := &InternalScanner{}
	return s.parameterIgnored(context.Background(), client, srv.URL+"/?id=1", param, "GET")
}

func TestParameterIgnored_TrueWhenServerIgnoresParam(t *testing.T) {
	if !ignoredFor(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>spa shell</html>") }) {
		t.Error("a server that ignores the parameter must be reported as ignoring it")
	}
}

// Regression: a numeric lookup answers every non-number with the same empty page
// but returns a different one for a real id. That parameter is injectable.
func TestParameterIgnored_FalseForNumericLookup(t *testing.T) {
	got := ignoredFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" {
			fmt.Fprint(w, "First name: admin")
			return
		}
		fmt.Fprint(w, "no results")
	})
	if got {
		t.Error("a parameter whose real value changes the page must not be skipped")
	}
}
