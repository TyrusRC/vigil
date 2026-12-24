package oob

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/client"

	"github.com/TyrusRC/vigil/internal/detection/oob/oobtest"
)

func TestNormalizeServer(t *testing.T) {
	good := map[string]string{
		"":                            "",
		"  ":                          "",
		"oob.example.com":             "https://oob.example.com",
		"oob.example.com:8443":        "https://oob.example.com:8443",
		"https://oob.example.com/":    "https://oob.example.com",
		"http://127.0.0.1:8080":       "http://127.0.0.1:8080",
		"https://[::1]:443":           "https://[::1]:443",
		" https://oob.example.com   ": "https://oob.example.com",
	}
	for in, want := range good {
		got, err := NormalizeServer(in)
		if err != nil || got != want {
			t.Errorf("NormalizeServer(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"ftp://oob.example.com", "https://", "https://user:hunter2@oob.example.com",
		"oob.example.com/path", "oob.example.com?q=1", "oob.example.com#f",
		"a.example.com,oast.pro", "bad host", "oob.example.com:0", "oob.example.com:99999",
		"-x.example.com",
	}
	for _, in := range bad {
		if got, err := NormalizeServer(in); err == nil {
			t.Errorf("NormalizeServer(%q) = %q, want an error", in, got)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error repeats credentials: %v", err)
		}
	}
}

func TestClientOptions_DefaultsUntouched(t *testing.T) {
	before := *client.DefaultOptions
	custom, err := clientOptions("oob.example.com", "tok")
	if err != nil {
		t.Fatal(err)
	}
	if custom.ServerURL != "https://oob.example.com" || custom.Token != "tok" || !custom.DisableHTTPFallback {
		t.Errorf("custom options = %+v", custom)
	}
	if *client.DefaultOptions != before {
		t.Error("library defaults were modified")
	}
	public, err := clientOptions("", "tok")
	if err != nil {
		t.Fatal(err)
	}
	if public.ServerURL != before.ServerURL || public.Token != "" || public.HTTPClient != nil {
		t.Errorf("public options changed: server %q", public.ServerURL)
	}
}

func TestNewClientWithToken(t *testing.T) {
	const token = "s3cret-token"
	srv := oobtest.New(t, token)

	c, err := NewClientWithToken(srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(c.GetURL(), "."+strings.TrimPrefix(srv.URL, "http://")) {
		t.Errorf("payload %q is not on the custom server", c.GetURL())
	}
	c.Close()

	_, err = NewClientWithToken(srv.URL, "wrong-token")
	if err == nil {
		t.Fatal("wrong token accepted")
	}
	if !strings.Contains(err.Error(), "cannot use OOB server "+srv.URL) || strings.Contains(err.Error(), "wrong-token") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestNewClientWithToken_Failures(t *testing.T) {
	const token = "s3cret-token"

	t.Run("unreachable", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		if _, err := NewClientWithServer(url); err == nil {
			t.Fatal("want an error")
		}
	})

	t.Run("reply echoing the token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "bad token "+r.Header.Get("Authorization"))
		}))
		defer srv.Close()
		_, err := NewClientWithToken(srv.URL, token)
		if err == nil || strings.Contains(err.Error(), token) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("no fallback from https to http", func(t *testing.T) {
		srv := oobtest.New(t, "")
		if _, err := NewClientWithToken(strings.TrimPrefix(srv.URL, "http://"), token); err == nil {
			t.Fatal("want an error")
		}
		if paths, _ := srv.Requests(); len(paths) != 0 {
			t.Errorf("requests sent over cleartext: %v", paths)
		}
	})

	t.Run("unverified certificate", func(t *testing.T) {
		hit := false
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
		defer srv.Close()
		if _, err := NewClientWithToken(srv.URL, token); err == nil || hit {
			t.Fatalf("err = %v, request delivered = %v", err, hit)
		}
	})

	t.Run("redirect not followed", func(t *testing.T) {
		other := oobtest.New(t, "")
		srv := httptest.NewServer(http.RedirectHandler(other.URL+"/register", http.StatusTemporaryRedirect))
		defer srv.Close()
		if _, err := NewClientWithToken(srv.URL, token); err == nil {
			t.Fatal("want an error")
		}
		if paths, _ := other.Requests(); len(paths) != 0 {
			t.Errorf("redirect followed: %v", paths)
		}
	})

	t.Run("token over remote cleartext", func(t *testing.T) {
		if _, err := NewClientWithToken("http://oob.example.com", token); err == nil {
			t.Fatal("want an error")
		}
	})
}
