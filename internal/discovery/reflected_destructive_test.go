package discovery

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

func TestReflectedKeepsStateChangingNamesBack(t *testing.T) {
	var mu sync.Mutex
	var seen strings.Builder
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		seen.WriteString("&" + r.URL.RawQuery + "&" + string(body))
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	for _, allow := range []bool{false, true} {
		seen.Reset()
		client := vigilhttp.NewClient()
		resp, err := client.Get(context.Background(), srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		d := NewReflectedParamDiscoverer().WithClient(client).WithDestructive(allow)
		if _, err := d.Discover(context.Background(), srv.URL, resp); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"logout", "reset", "disable", "confirm", "activate", "delete"} {
			// "delete" is in neither list today.
			if got := strings.Contains(seen.String(), "&"+name+"="); got != (allow && name != "delete") {
				t.Errorf("destructive %v: %s sent: %v", allow, name, got)
			}
		}
	}
}
