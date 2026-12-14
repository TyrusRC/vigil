package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionCommandPrintsCurrentVersion(t *testing.T) {
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"version"})
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	want := "vigil " + currentVersion() + "\n"
	if got := out.String(); got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if !strings.HasPrefix(out.String(), "vigil ") {
		t.Fatalf("version output missing prefix: %q", out.String())
	}
}
