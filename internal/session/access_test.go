package session

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/http"
)

func page(code int, body string) Getter {
	return func(context.Context, string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Body: body, Headers: map[string]string{}}, nil
	}
}

func TestAccessRequired(t *testing.T) {
	big := strings.Repeat("x", 1000)
	redirect := func(context.Context, string) (*http.Response, error) {
		return &http.Response{StatusCode: 302, Headers: map[string]string{"Location": "/login.php"}}, nil
	}
	tests := []struct {
		name         string
		authed, anon Getter
		required, ok bool
	}{
		{"same page for everyone is public", page(200, big), page(200, big), false, true},
		{"anonymous forbidden", page(200, big), page(403, "no"), true, true},
		{"anonymous unauthorized", page(200, big), page(401, ""), true, true},
		{"anonymous sent to login", page(200, big), redirect, true, true},
		{"anonymous gets a much smaller page", page(200, big), page(200, "login form"), true, true},
		{"missing for both is not login-gated", page(404, "nf"), page(404, "nf"), false, true},
		{"transport error is no evidence", page(200, big), func(context.Context, string) (*http.Response, error) { return nil, errors.New("down") }, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, ok := AccessRequired(context.Background(), tt.authed, tt.anon, "http://x/a")
			if req != tt.required || ok != tt.ok {
				t.Errorf("got required=%v ok=%v, want %v %v", req, ok, tt.required, tt.ok)
			}
		})
	}
}
