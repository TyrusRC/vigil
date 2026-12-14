package session

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCSRFRefreshFindsMetaAndInputTokens(t *testing.T) {
	pages := map[string]string{
		"meta":  `<head><meta name="csrf-token" content="tok-meta"></head>`,
		"input": `<form><input type="hidden" name="_csrf" value="tok-input"></form>`,
	}
	for name, page := range pages {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Cookie") != "sid=1" {
				http.Error(w, "no cookie", 401)
				return
			}
			fmt.Fprint(w, page)
		}))
		refresh, err := NewCSRFRefresh(srv.Client(), srv.URL, "", "")
		if err != nil {
			t.Fatal(err)
		}
		got, err := refresh(context.Background(), "sid=1")
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got["X-CSRF-Token"] != "tok-"+name {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestCSRFRefreshReportsMissingToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html></html>") }))
	defer srv.Close()
	refresh, _ := NewCSRFRefresh(srv.Client(), srv.URL, "", "")
	if _, err := refresh(context.Background(), ""); err == nil {
		t.Fatal("expected an error when no token is on the page")
	}
}

func TestCSRFRefreshRejectsBadPattern(t *testing.T) {
	if _, err := NewCSRFRefresh(nil, "http://x", "", "("); err == nil {
		t.Fatal("expected invalid pattern error")
	}
}

func TestTokenRefreshReadsNestedPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		fmt.Fprint(w, `{"data":{"token":"abc.def"}}`)
	}))
	defer srv.Close()
	refresh, err := NewTokenRefresh(srv.Client(), TokenRequest{URL: srv.URL, Body: `{"refresh":"r"}`, Path: "data.token"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := refresh(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got["Authorization"] != "Bearer abc.def" {
		t.Errorf("got %v", got)
	}
}

func TestTokenRefreshErrors(t *testing.T) {
	if _, err := NewTokenRefresh(nil, TokenRequest{}); err == nil {
		t.Error("empty URL must fail")
	}
	if _, err := NewTokenRefresh(nil, TokenRequest{URL: "http://x", Body: "{bad"}); err == nil {
		t.Error("invalid JSON body must fail")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 401) }))
	defer srv.Close()
	refresh, _ := NewTokenRefresh(srv.Client(), TokenRequest{URL: srv.URL})
	if _, err := refresh(context.Background(), ""); err == nil {
		t.Error("HTTP 401 must fail")
	}
}

func TestSessionRefreshHeadersKeepsOldValueOnFailure(t *testing.T) {
	var calls atomic.Int32
	s := New("", nil, "", "")
	s.AddRefresh(func(context.Context, string) (map[string]string, error) {
		if calls.Add(1) > 1 {
			return nil, fmt.Errorf("boom")
		}
		return map[string]string{"Authorization": "Bearer one"}, nil
	})
	if err := s.RefreshHeaders(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshHeaders(context.Background()); err == nil {
		t.Fatal("second refresh should report the failure")
	}
	if got := s.Headers()["Authorization"]; got != "Bearer one" {
		t.Errorf("header = %q, want the previous token kept", got)
	}
	if s.Refreshes() != 1 {
		t.Errorf("refreshes = %d", s.Refreshes())
	}
}

func TestSessionHeadersReturnsCopy(t *testing.T) {
	s := New("", nil, "", "")
	s.AddRefresh(func(context.Context, string) (map[string]string, error) { return map[string]string{"A": "1"}, nil })
	_ = s.RefreshHeaders(context.Background())
	s.Headers()["A"] = "mutated"
	if s.Headers()["A"] != "1" {
		t.Error("Headers must return a copy")
	}
}
