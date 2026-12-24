package scanner

import (
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/detection/oob/oobtest"
)

func TestNewInternalScanner_CustomOOBServer(t *testing.T) {
	const token = "s3cret-token"
	srv := oobtest.New(t, token)

	config := QuickProfile().Config
	config.OOBServer, config.OOBToken = srv.URL, token

	// OOB off: the server is not contacted at all.
	s, err := NewInternalScanner(config)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if paths, _ := srv.Requests(); len(paths) != 0 {
		t.Fatalf("OOB disabled, but the server got %v", paths)
	}

	config.EnableOOB = true
	s, err = NewInternalScanner(config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.startOOBClientAsync() // must keep the client already registered
	if !s.waitForOOBClient(0) && !s.waitForOOBClient(1e9) {
		t.Fatal("OOB client not ready")
	}
	if paths, _ := srv.Requests(); len(paths) != 1 || paths[0] != "/register" {
		t.Errorf("requests = %v, want one registration", paths)
	}

	config.OOBToken = "wrong-token"
	if _, err := NewInternalScanner(config); err == nil || !strings.Contains(err.Error(), "--no-oob") || strings.Contains(err.Error(), "wrong-token") {
		t.Errorf("error = %v", err)
	}
}
