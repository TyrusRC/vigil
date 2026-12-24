// Package oobtest is a local stand-in for an interactsh server, for tests.
package oobtest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Server records the requests it gets and accepts registrations.
type Server struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
	auth  []string
}

// New starts a plain-http server on loopback that requires token, if not empty.
func New(t *testing.T, token string) *Server {
	t.Helper()
	s := &Server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.Path)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.mu.Unlock()
		if token != "" && r.Header.Get("Authorization") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"message":"registration successful"}`)
	}))
	t.Cleanup(s.Close)
	return s
}

// Requests returns the paths and Authorization headers seen so far.
func (s *Server) Requests() (paths, auth []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...), append([]string(nil), s.auth...)
}
