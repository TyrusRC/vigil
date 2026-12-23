package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

func TestMarkAuthRequiredSplitsPublicAndPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private" && r.Header.Get("Cookie") == "" {
			http.Error(w, "login first", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, strings.Repeat("content ", 50))
	}))
	defer srv.Close()

	pub := core.NewFinding("A", core.SeverityHigh)
	pub.URL = srv.URL + "/public"
	priv := core.NewFinding("B", core.SeverityHigh)
	priv.URL = srv.URL + "/private"
	markAuthRequired(context.Background(), core.Findings{pub, priv}, "sid=1", nil, vigilhttp.NewClient())

	if pub.AuthRequired == nil || *pub.AuthRequired {
		t.Errorf("public URL must be marked not login-gated: %v", pub.AuthRequired)
	}
	if priv.AuthRequired == nil || !*priv.AuthRequired {
		t.Errorf("private URL must be marked login-gated: %v", priv.AuthRequired)
	}
}

func TestMarkAuthRequiredWithoutCredentialsDoesNothing(t *testing.T) {
	f := core.NewFinding("A", core.SeverityHigh)
	f.URL = "http://127.0.0.1:1/x"
	markAuthRequired(context.Background(), core.Findings{f}, "", nil, vigilhttp.NewClient())
	if f.AuthRequired != nil {
		t.Error("nothing should be probed without credentials")
	}
}
