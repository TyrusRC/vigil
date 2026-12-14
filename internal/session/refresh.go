package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	nethttp "net/http"
	"regexp"
	"strings"
	"time"
)

// HeaderRefresh fetches fresh header values (a bearer token, a CSRF token).
// cookie is the session cookie currently in use.
type HeaderRefresh func(ctx context.Context, cookie string) (map[string]string, error)

const maxRefreshBody = 1 << 20

// defaultCSRFPattern finds the common CSRF token shapes: a meta tag, or a
// hidden input whose name mentions csrf/xsrf/token.
var defaultCSRFPattern = regexp.MustCompile(
	`(?i)<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)["']` +
		`|<input[^>]+name=["'][^"']*(?:csrf|xsrf|token)[^"']*["'][^>]+value=["']([^"']+)["']`)

// NewCSRFRefresh returns a refresher that GETs pageURL with the session cookie
// and sends the CSRF token found there in header (default X-CSRF-Token).
// pattern is an optional regexp whose first non-empty group is the token.
func NewCSRFRefresh(client *nethttp.Client, pageURL, header, pattern string) (HeaderRefresh, error) {
	if pageURL == "" {
		return nil, errors.New("csrf refresh needs a page URL")
	}
	if header == "" {
		header = "X-CSRF-Token"
	}
	re := defaultCSRFPattern
	if pattern != "" {
		var err error
		if re, err = regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("invalid csrf pattern: %w", err)
		}
	}
	return func(ctx context.Context, cookie string) (map[string]string, error) {
		req, err := nethttp.NewRequestWithContext(ctx, nethttp.MethodGet, pageURL, nethttp.NoBody)
		if err != nil {
			return nil, err
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		body, err := doRefresh(client, req)
		if err != nil {
			return nil, err
		}
		token := firstGroup(re.FindStringSubmatch(body))
		if token == "" {
			return nil, fmt.Errorf("no CSRF token found at %s", pageURL)
		}
		return map[string]string{header: token}, nil
	}, nil
}

// TokenRequest describes a JSON endpoint that issues an access token: a login
// or a refresh-token call.
type TokenRequest struct {
	URL    string // endpoint to POST to
	Body   string // JSON request body (may be empty)
	Path   string // dotted path to the token in the response, default access_token
	Header string // header to set, default Authorization
	Prefix string // value prefix, default "Bearer "
}

// NewTokenRefresh returns a refresher that POSTs the request and lifts the
// token out of the JSON response into a header.
func NewTokenRefresh(client *nethttp.Client, tr TokenRequest) (HeaderRefresh, error) {
	if tr.URL == "" {
		return nil, errors.New("token refresh needs a URL")
	}
	if tr.Path == "" {
		tr.Path = "access_token"
	}
	if tr.Header == "" {
		tr.Header = "Authorization"
	}
	// The Authorization header carries a bearer token; any other header carries
	// the raw token.
	if strings.EqualFold(tr.Header, "Authorization") && tr.Prefix == "" {
		tr.Prefix = "Bearer "
	}
	if tr.Body != "" && !json.Valid([]byte(tr.Body)) {
		return nil, errors.New("token body is not valid JSON")
	}
	return func(ctx context.Context, cookie string) (map[string]string, error) {
		req, err := nethttp.NewRequestWithContext(ctx, nethttp.MethodPost, tr.URL, bytes.NewBufferString(tr.Body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		body, err := doRefresh(client, req)
		if err != nil {
			return nil, err
		}
		token, err := jsonString(body, tr.Path)
		if err != nil {
			return nil, fmt.Errorf("token response from %s: %w", tr.URL, err)
		}
		return map[string]string{tr.Header: tr.Prefix + token}, nil
	}, nil
}

func doRefresh(client *nethttp.Client, req *nethttp.Request) (string, error) {
	if client == nil {
		client = &nethttp.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRefreshBody))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("%s returned %d", req.URL.Redacted(), resp.StatusCode)
	}
	return string(data), nil
}

func firstGroup(m []string) string {
	for _, g := range m[min(1, len(m)):] {
		if g != "" {
			return g
		}
	}
	return ""
}

// jsonString reads a dotted path (a.b.c) from a JSON document and returns it
// as a non-empty string.
func jsonString(doc, path string) (string, error) {
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		return "", errors.New("response is not JSON")
	}
	for _, key := range strings.Split(path, ".") {
		obj, ok := v.(map[string]any)
		if !ok {
			return "", fmt.Errorf("path %q not found", path)
		}
		if v, ok = obj[key]; !ok {
			return "", fmt.Errorf("path %q not found", path)
		}
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("path %q is not a non-empty string", path)
	}
	return s, nil
}
