package zap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxAPIAnswer = 64 << 20

// api calls ZAP's JSON API on loopback.
type api struct {
	base, key string
	http      *http.Client
}

func newAPI(port int, key string) *api {
	return &api{
		base: fmt.Sprintf("http://127.0.0.1:%d/JSON/", port),
		key:  key,
		// Never through a proxy from the environment.
		http: &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Minute},
	}
}

// call sends one request, for example "core/view/version", and decodes the
// answer into out unless it is nil.
func (a *api) call(ctx context.Context, method string, params map[string]string, out any) error {
	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+method+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-ZAP-API-Key", a.key)
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIAnswer))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ZAP API %s: %s: %.200s", method, resp.Status, body)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("ZAP API %s: %w", method, err)
	}
	return nil
}
