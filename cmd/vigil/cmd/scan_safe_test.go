package cmd

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/scanner"
)

func TestApplySafe_WinsOverEverything(t *testing.T) {
	oldInternal, oldMass := internalOnly, massAssign
	defer func() { internalOnly, massAssign = oldInternal, oldMass }()
	massAssign = true

	// Start with everything on, as if every opt-in flag had been given.
	cfg := scanner.DefaultInternalConfig()
	v := reflect.ValueOf(cfg).Elem()
	for i := range v.NumField() {
		if f := v.Field(i); f.Kind() == reflect.Bool {
			f.SetBool(true)
		}
	}
	cfg.APISpecURL = "https://a.test/openapi.json"

	var out bytes.Buffer
	applySafe(cfg, &out) // panics if a listed field does not exist
	for reason, fields := range unsafeChecks {
		for _, f := range fields {
			if v.FieldByName(f).Bool() {
				t.Errorf("%s is still on (%s)", f, reason)
			}
		}
	}
	if !internalOnly || cfg.APISpecURL != "" || len(cfg.ExcludeTemplateTags) == 0 {
		t.Error("external tools, the API spec runner or intrusive templates are still on")
	}
	if !cfg.EnableSQLi || !cfg.EnableXSS || !cfg.EnableSecHeaders {
		t.Error("--safe must keep ordinary detection on")
	}
	if !strings.Contains(out.String(), "--mass-assign") {
		t.Errorf("no notice about an overridden flag: %q", out.String())
	}
}
