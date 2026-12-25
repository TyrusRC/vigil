package exposure

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

func TestDirectoryListing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/files/" {
			fmt.Fprint(w, "<html><title>Index of /files</title></html>")
			return
		}
		fmt.Fprint(w, "<html><title>Index of products</title></html>")
	}))
	defer srv.Close()

	d := New(vigilhttp.NewClient())
	if d.directoryListing(context.Background(), srv.URL+"/files/") == nil {
		t.Error("listing not reported")
	}
	if d.directoryListing(context.Background(), srv.URL+"/") != nil {
		t.Error("an ordinary page is not a listing")
	}
}
