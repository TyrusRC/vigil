package scoring

import "testing"

func TestScore(t *testing.T) {
	tests := []struct {
		vector string
		want   float64
	}{
		// Reference values from the CVSS v4.0 specification calculator.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0},
	}
	for _, tt := range tests {
		got, err := Score(tt.vector)
		if err != nil {
			t.Fatalf("Score(%q) error: %v", tt.vector, err)
		}
		if got != tt.want {
			t.Errorf("Score(%q) = %v, want %v", tt.vector, got, tt.want)
		}
	}
}

func TestScore_Invalid(t *testing.T) {
	for _, v := range []string{
		"", "garbage",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // v3.1 is no longer accepted
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H",       // incomplete
	} {
		if _, err := Score(v); err == nil {
			t.Errorf("Score(%q) expected error, got nil", v)
		}
	}
}

func TestRating(t *testing.T) {
	tests := []struct {
		score float64
		want  string
	}{
		{0, "None"}, {0.1, "Low"}, {3.9, "Low"}, {4.0, "Medium"},
		{6.9, "Medium"}, {7.0, "High"}, {8.9, "High"}, {9.0, "Critical"}, {10, "Critical"},
	}
	for _, tt := range tests {
		if got := Rating(tt.score); got != tt.want {
			t.Errorf("Rating(%v) = %q, want %q", tt.score, got, tt.want)
		}
	}
}
