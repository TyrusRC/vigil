package cmd

import (
	"context"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/TyrusRC/vigil/internal/api"
)

// A request decides for itself; flags of the process must not leak into it.
func TestScanRunner_ZAPFollowsTheRequest(t *testing.T) {
	oldZAP, oldExcludes, oldInternal := noZAP, noDefaultExcludes, internalOnly
	defer func() { noZAP, noDefaultExcludes, internalOnly = oldZAP, oldExcludes, oldInternal }()

	configure := func(cfg api.ScanConfig) (off, destructive, safe bool) {
		t.Helper()
		transport, internal, err := scanRunner{}.configure(&cfg)
		if err != nil {
			t.Fatal(err)
		}
		if transport.ZAP == nil {
			return true, false, internal.Safe
		}
		return false, transport.ZAP.AllowDestructive, internal.Safe
	}
	for _, flags := range []bool{false, true} {
		noZAP, noDefaultExcludes, internalOnly = flags, flags, false
		if off, destructive, safe := configure(api.ScanConfig{}); off || destructive || safe {
			t.Errorf("default: off %v, destructive %v, safe %v", off, destructive, safe)
		}
		if off, _, _ := configure(api.ScanConfig{NoZAP: true}); !off {
			t.Error("no_zap is ignored")
		}
		if _, destructive, _ := configure(api.ScanConfig{NoDefaultExcludes: true}); !destructive {
			t.Error("no_default_excludes is ignored")
		}
		if _, destructive, safe := configure(api.ScanConfig{Safe: true, NoDefaultExcludes: true}); destructive || !safe {
			t.Errorf("safe: destructive %v, safe %v", destructive, safe)
		}
	}
	if internalOnly {
		t.Error("a safe request changed the process's own settings")
	}
	_, internal, err := scanRunner{}.configure(&api.ScanConfig{Safe: true})
	if err != nil {
		t.Fatal(err)
	}
	for profile, passive := range map[string]bool{"normal": false, "thorough": false, "passive": true} {
		transport, _, err := scanRunner{}.configure(&api.ScanConfig{Safe: true, Profile: profile})
		if err != nil {
			t.Fatal(err)
		}
		if !transport.ZAP.Safe || transport.ZAP.Passive != passive {
			t.Errorf("safe %s: ZAP settings %+v", profile, transport.ZAP)
		}
	}
	if internal.EnableOOB || internal.EnableSmuggling || internal.EnableRaceCond {
		t.Error("safe leaves intrusive checks on")
	}
}

func TestHandleSignals(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	signals, code := make(chan os.Signal), make(chan int, 1)
	go handleSignals(signals, ctx, cancel, func(c int) { code <- c })
	signals <- os.Interrupt
	<-ctx.Done()
	select {
	case c := <-code:
		t.Fatalf("exited with %d on the first signal", c)
	default:
	}
	signals <- syscall.SIGTERM
	if c := <-code; c != 128+15 {
		t.Errorf("exit code %d", c)
	}
}

// The GitHub Action builds this image, and a scan without ZAP is incomplete.
func TestDockerfile_InstallsPinnedZAP(t *testing.T) {
	b, err := os.ReadFile("../../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	_, final, _ := strings.Cut(string(b), "AS build")
	if !regexp.MustCompile(`(?m)^FROM eclipse-temurin:\S+@sha256:[0-9a-f]{64}$`).MatchString(final) {
		t.Error("the Java image is not pinned by digest")
	}
	if !strings.Contains(final, "ENV VIGIL_ZAP_DIR=/opt/zap") || !strings.Contains(final, "RUN vigil tools install zap --dir /opt/zap") {
		t.Error("the image does not install ZAP where scans look for it")
	}
}
