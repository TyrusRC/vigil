package cmd

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/scanner"
)

func TestZAPSettings_FollowsSkipTestAndParam(t *testing.T) {
	var log bytes.Buffer
	cfg := scanner.DefaultInternalConfig()
	s, err := zapSettings(false, false, "", cfg, &log)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.SkipRules) != 0 || log.Len() != 0 {
		t.Errorf("default: skips %v, log %q", s.SkipRules, log.String())
	}
	safe := scanner.DefaultInternalConfig()
	makeSafe(safe)
	if s, err = zapSettings(false, false, "", safe, &log); err != nil || log.Len() != 0 {
		t.Errorf("safe: err %v, log %q", err, log.String())
	}
	if err := applySkip(cfg, []string{"sqli"}); err != nil {
		t.Fatal(err)
	}
	if s, err = zapSettings(false, false, "", cfg, &log); err != nil || !slices.Contains(s.SkipRules, "40018") {
		t.Errorf("--skip sqli: err %v, skips %v", err, s.SkipRules)
	}
	cfg = scanner.DefaultInternalConfig()
	cfg.OnlyParams = []string{"id"}
	if s, err = zapSettings(false, false, "", cfg, &log); err != nil || !s.Passive || !strings.Contains(log.String(), "parameters") {
		t.Errorf("--param: err %v, passive %v, log %q", err, s.Passive, log.String())
	}
}
