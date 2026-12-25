package discovery

import (
	"context"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/http"
)

// ReflectedParamDiscoverer tries common parameter names and checks if the
// value is reflected in the response. This catches hidden query parameters
// that aren't exposed via HTML forms or links.
type ReflectedParamDiscoverer struct {
	client      *http.Client
	destructive bool
}

// stateChanging are names that may make an application act on sight.
var stateChanging = map[string]bool{}

func init() {
	for _, n := range strings.Fields("logout logoff signout reset disable enable confirm activate deactivate delete remove destroy revoke register signup invite verify unsubscribe purge drop cancel approve") {
		stateChanging[n] = true
	}
}

// WithDestructive also sends parameter names that may change state.
func (r *ReflectedParamDiscoverer) WithDestructive(allow bool) *ReflectedParamDiscoverer {
	r.destructive = allow
	return r
}

// sends reports whether a guessed name may be sent.
func (r *ReflectedParamDiscoverer) sends(name string) bool {
	return r.destructive || !stateChanging[name]
}

// NewReflectedParamDiscoverer creates a new ReflectedParamDiscoverer.
func NewReflectedParamDiscoverer() *ReflectedParamDiscoverer {
	return &ReflectedParamDiscoverer{}
}

// WithClient sets the HTTP client.
func (r *ReflectedParamDiscoverer) WithClient(c *http.Client) *ReflectedParamDiscoverer {
	r.client = c
	return r
}

// Name returns the discoverer identifier.
func (r *ReflectedParamDiscoverer) Name() string {
	return "reflected-param"
}

// commonParams is a list of commonly injectable query/form parameter names.
var commonParams = []string{
	"id", "name", "q", "query", "search", "s",
	"page", "url", "file", "path", "dir",
	"cmd", "exec", "command",
	"user", "username", "email", "password",
	"redirect", "next", "return", "goto", "target",
	"template", "lang", "locale", "theme",
	"callback", "cb", "jsonp",
	"sort", "order", "orderby", "sort_by",
	"filter", "category", "type", "action",
	"input", "data", "value", "text", "content", "body", "message",
	"title", "comment", "description",
	"token", "key", "api_key",
	"format", "output", "view", "mode",
	"debug", "test", "admin",
	"ref", "reference", "source",
	"host", "domain", "site",
	"ip", "port", "address",
	"from", "to", "date", "start", "end",
	"limit", "offset", "count", "size", "num",
	"include", "require", "load", "read", "fetch",
	"payload", "expr", "expression", "code",
}

// Discover tries common parameter names and returns those that produce
// a different response (reflected value, different body, status change).
func (r *ReflectedParamDiscoverer) Discover(ctx context.Context, targetURL string, resp *http.Response) ([]core.Parameter, error) {
	if r.client == nil || resp == nil {
		return nil, nil
	}

	marker := "vigilprobe7x3k"
	params := r.discoverQuery(ctx, targetURL)

	// POST probes: try each common param as a form-urlencoded body param,
	// then as a JSON body param. Catches endpoints that only accept POST.
	postBaseline, _ := r.client.Post(ctx, targetURL, "")
	postBaseLen := 0
	if postBaseline != nil {
		postBaseLen = len(postBaseline.Body)
	}

	for _, name := range commonParams {
		if !r.sends(name) {
			continue
		}
		select {
		case <-ctx.Done():
			return params, nil
		default:
		}

		// form-urlencoded POST
		formResp, err := r.client.Post(ctx, targetURL, name+"="+marker)
		if err == nil && formResp != nil {
			if strings.Contains(formResp.Body, marker) || abs(len(formResp.Body)-postBaseLen) > 10 {
				params = append(params, core.Parameter{
					Name:      name,
					Location:  core.ParamLocationBody,
					Method:    "POST",
					Type:      "string",
					SourceURL: targetURL,
				})
				continue
			}
		}

		// JSON POST
		jsonBody := `{"` + name + `":"` + marker + `"}`
		jsonResp, err := r.client.PostJSON(ctx, targetURL, jsonBody)
		if err == nil && jsonResp != nil {
			if strings.Contains(jsonResp.Body, marker) || abs(len(jsonResp.Body)-postBaseLen) > 10 {
				params = append(params, core.Parameter{
					Name:        name,
					Location:    core.ParamLocationBody,
					Method:      "POST",
					ContentType: "application/json",
					Type:        "string",
					SourceURL:   targetURL,
				})
			}
		}
	}

	return params, nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
