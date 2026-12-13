// Package scoring scores findings with CVSS v4.0 (via the go-cvss library) and
// supplies representative default vectors for findings that carry no
// externally-provided score.
package scoring

import (
	"fmt"

	cvss40 "github.com/pandatix/go-cvss/40"
)

// Score parses a CVSS v4.0 vector and returns its base score (0.0-10.0).
// The library validates every metric and computes the score from the
// specification's lookup tables, so no scoring math lives in vigil.
func Score(vector string) (float64, error) {
	v, err := cvss40.ParseVector(vector)
	if err != nil {
		return 0, fmt.Errorf("invalid CVSS v4.0 vector %q: %w", vector, err)
	}
	return v.Score(), nil
}

// Rating maps a score to the CVSS qualitative severity rating.
func Rating(score float64) string {
	switch r, _ := cvss40.Rating(score); r {
	case "CRITICAL":
		return "Critical"
	case "HIGH":
		return "High"
	case "MEDIUM":
		return "Medium"
	case "LOW":
		return "Low"
	default:
		return "None"
	}
}
