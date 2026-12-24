package core

import "testing"

func TestJoinPath(t *testing.T) {
	for _, tc := range [][3]string{
		{"http://h", "a", "http://h/a"},
		{"http://h/", "/a", "http://h/a"},
		{"http://h/s?q=a", "a.php", "http://h/s/a.php"},
		{"http://h?q=/x", "a", "http://h/a"},
		{"http://h/s#/route", "a", "http://h/s/a"},
		{"http://h/a%2Fb", "c?d=1", "http://h/a%2Fb/c?d=1"},
	} {
		if got := JoinPath(tc[0], tc[1]); got != tc[2] {
			t.Errorf("JoinPath(%q, %q) = %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}

func TestDirURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://h":                  "http://h",
		"http://h.php":              "http://h.php",
		"http://h/":                 "http://h",
		"http://h/app/":             "http://h/app",
		"http://h/search?q=a":       "http://h/search",
		"http://h/index.php?p=a/b":  "http://h",
		"http://h/app/Login.ASPX#x": "http://h/app",
		"http://h/api/v1.0":         "http://h/api/v1.0",
	} {
		if got := DirURL(in); got != want {
			t.Errorf("DirURL(%q) = %q, want %q", in, got, want)
		}
	}
}
