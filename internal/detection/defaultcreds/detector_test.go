package defaultcreds

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

const loginForm = `<html><body><form method="POST" action="/login">
<input type="text" name="username">
<input type="password" name="password">
<input type="submit" value="Login">
</form></body></html>`

func TestDetect_FindsAcceptedDefaultPair(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, loginForm)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("username") == "admin" && r.FormValue("password") == "admin123" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	f, err := Detect(context.Background(), srv.URL+"/login", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if f == nil {
		t.Fatal("expected a finding for the accepted default pair")
	}
	if f.Evidence == "" || f.Severity != "critical" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

func TestDetect_NoFindingWhenNoPairAccepted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, loginForm)
			return
		}
		fmt.Fprint(w, "invalid credentials")
	}))
	defer srv.Close()

	f, err := Detect(context.Background(), srv.URL+"/login", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if f != nil {
		t.Fatalf("expected no finding, got %+v", f)
	}
}

// A login form that hands out a session cookie to any submission at all
// (misconfigured, or simply always-200-with-cookie) must not be reported as
// accepting default credentials: the control attempt also "succeeds".
func TestDetect_SkipsWhenControlAlsoSucceeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, loginForm)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "anything-goes"})
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	f, err := Detect(context.Background(), srv.URL+"/login", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if f != nil {
		t.Fatalf("expected no finding when the control attempt also succeeds, got %+v", f)
	}
}
