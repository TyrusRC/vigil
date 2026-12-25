package cmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestTemplatesRefusesOutOfScopeTarget(t *testing.T) {
	saved := templatesOpts
	defer func() { templatesOpts = saved }()
	templatesOpts.scopeHosts = []string{"*.example.com"}
	templatesOpts.protocol, templatesOpts.level = "http", "light"

	err := runTemplates(&cobra.Command{}, []string{"https://other.test"})
	if err == nil || !strings.Contains(err.Error(), "outside the scope") {
		t.Fatalf("got %v", err)
	}
}

func TestTemplateScope(t *testing.T) {
	guard, err := templateScope([]string{"https://a.test/x", "b.test", "c.test:8443"}, nil, []string{"/private"})
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]bool{
		"https://a.test/y": true, "dns://b.test": true, "ssl://c.test:8443": true,
		"https://d.test/": false, "https://a.test/private": false, "https://a.test/logout": false,
	} {
		if got := guard.InScope(target); got != want {
			t.Errorf("%s: in scope %v, want %v", target, got, want)
		}
	}
}

func TestExcludedForAny(t *testing.T) {
	targets := []string{"https://a.test", "https://b.test/app"}
	guard, err := templateScope(targets, nil, []string{"^/app/x"})
	if err != nil {
		t.Fatal(err)
	}
	excluded := excludedForAny(guard, targets)
	if !excluded("/x") || excluded("/y") {
		t.Error("a path excluded under a target's base path must be left out, others kept")
	}
}

func TestTemplateRootsNeedsTheBundleLayout(t *testing.T) {
	if _, err := templateRoots(t.TempDir(), "standard", "http"); err == nil {
		t.Error("an empty bundle must be an error")
	}
}

// A run that could not cover its target must not look complete.
func TestTemplatesIncompleteRunFails(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	saved := templatesOpts
	defer func() { templatesOpts = saved }()
	templatesOpts.protocol, templatesOpts.level = "http", "light"
	templatesOpts.templates = "../../../internal/nucleirun/testdata/bundle"
	templatesOpts.summary = filepath.Join(t.TempDir(), "summary.json")

	c := &cobra.Command{}
	c.SetOut(io.Discard)
	err := runTemplates(c, []string{"http://127.0.0.1:1"})
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("got %v", err)
	}
	got, err := os.ReadFile(templatesOpts.summary)
	if err != nil || !strings.Contains(string(got), `"complete":false`) {
		t.Errorf("summary %s, %v", got, err)
	}
}
