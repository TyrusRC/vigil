package core

import "strings"

// pageExtensions mark a last path segment as a script or page, not a directory.
var pageExtensions = []string{
	".php", ".asp", ".aspx", ".ashx", ".jsp", ".jspx", ".do", ".action",
	".cgi", ".pl", ".cfm", ".html", ".htm",
}

// JoinPath appends probePath to the path of target. The target's query and
// fragment are dropped: appended after them a probe only changes a parameter
// value (or is never sent), so a normal page answers for the probed file.
// It works on the string, so encoded or unusual path bytes are not rewritten.
func JoinPath(target, probePath string) string {
	return strings.TrimRight(stripQuery(target), "/") + "/" + strings.TrimLeft(probePath, "/")
}

// DirURL returns the directory of target, without query, fragment or trailing
// slash. A last segment such as index.php is removed; other segments are kept,
// since /app usually is an application mounted at that directory.
func DirURL(target string) string {
	dir := strings.TrimRight(stripQuery(target), "/")

	host := 0
	if i := strings.Index(dir, "://"); i >= 0 {
		host = i + len("://")
	}
	slash := strings.LastIndex(dir[host:], "/")
	if slash < 0 {
		return dir
	}
	last := strings.ToLower(dir[host+slash+1:])
	for _, ext := range pageExtensions {
		if strings.HasSuffix(last, ext) {
			return strings.TrimRight(dir[:host+slash], "/")
		}
	}
	return dir
}

func stripQuery(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		return target[:i]
	}
	return target
}
