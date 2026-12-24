package oob

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/interactsh/pkg/client"
	"github.com/projectdiscovery/retryablehttp-go"
)

// TokenEnv is the environment variable holding the auth token of a self-hosted
// interactsh server.
const TokenEnv = "VIGIL_OOB_TOKEN"

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*\.?$`)

// NormalizeServer validates a user-supplied interactsh server (a host, host:port
// or http(s) URL) and returns it as scheme://host[:port]. A bare host means
// https. An empty input stays empty: the public servers.
//
// The errors never repeat the input, which may carry credentials.
func NormalizeServer(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, ",") {
		return "", errors.New("invalid OOB server: give exactly one server")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("invalid OOB server: not a host or URL")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", errors.New("invalid OOB server: only http and https are supported")
	case u.User != nil:
		return "", fmt.Errorf("invalid OOB server: credentials in the URL are not allowed, use %s", TokenEnv)
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", errors.New("invalid OOB server: a path, query or fragment is not allowed")
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil && !hostnameRE.MatchString(host) {
		return "", errors.New("invalid OOB server: bad host name")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid OOB server: bad port")
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

// clientOptions builds the interactsh options for one client. It always copies
// the library defaults, which are a shared pointer.
//
// For a custom server it also turns off the library's https-to-http fallback,
// verifies the TLS certificate (the library's own client does not) and refuses
// redirects, so neither the token nor the scan data can end up anywhere else.
func clientOptions(server, token string) (*client.Options, error) {
	opts := *client.DefaultOptions
	server, err := NormalizeServer(server)
	if err != nil {
		return nil, err
	}
	if server == "" {
		return &opts, nil // public servers; a token is never sent to them
	}

	u, _ := url.Parse(server)
	if token != "" && u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, errors.New("refusing to send the OOB token over cleartext http: use an https server")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	httpOpts := retryablehttp.DefaultOptionsSpraying
	httpOpts.Timeout = 10 * time.Second
	httpOpts.HttpClient = &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	httpClient := retryablehttp.NewClient(httpOpts)
	httpClient.HTTPClient2 = httpClient.HTTPClient // its own HTTP/2 fallback skips verification

	opts.ServerURL = server
	opts.Token = token
	opts.DisableHTTPFallback = true
	opts.HTTPClient = httpClient
	return &opts, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
