package cmd

import (
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"github.com/TyrusRC/vigil/internal/scanner"
)

// applySkip turns off the named detector classes. It replaces a long list of
// per-detector --no-* flags with one --skip a,b,c. An unknown name is an error
// that lists the valid ones, so a typo cannot silently leave a detector on.
// Skipping an opt-in class is allowed and does nothing.
func applySkip(cfg *scanner.InternalScanConfig, names []string) error {
	byName := make(map[string]detectorClass, len(detectorClasses))
	for _, c := range detectorClasses {
		byName[c.name] = c
	}
	v := reflect.ValueOf(cfg).Elem()
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		class, ok := byName[name]
		if !ok {
			return fmt.Errorf("unknown detector %q for --skip (see `vigil scan --list-detectors`)", raw)
		}
		field := v.FieldByName(class.field)
		if field.IsValid() && field.Kind() == reflect.Bool && field.CanSet() {
			field.SetBool(false)
		}
	}
	return nil
}

// printDetectorList writes every detector class with whether it runs by
// default, so users can pick names for --skip and --test.
func printDetectorList(w io.Writer) {
	defaults := scanner.DefaultInternalConfig()
	v := reflect.ValueOf(defaults).Elem()
	type row struct{ name, state string }
	var rows []row
	for _, c := range detectorClasses {
		state := "default"
		switch {
		case c.optIn:
			state = "opt-in (intrusive)"
		case c.needURL != "":
			state = "needs a login/auth URL option"
		default:
			if f := v.FieldByName(c.field); f.IsValid() && f.Kind() == reflect.Bool && !f.Bool() {
				state = "off by default"
			}
		}
		rows = append(rows, row{c.name, state})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].name < rows[j].name })
	fmt.Fprintln(w, "Detector classes (use with --skip a,b or --test a,b):")
	for _, r := range rows {
		fmt.Fprintf(w, "  %-24s %s\n", r.name, r.state)
	}
}
