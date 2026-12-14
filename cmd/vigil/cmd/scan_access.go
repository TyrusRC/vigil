package cmd

import (
	"context"
	"sync"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/session"
)

const (
	accessProbeLimit   = 60               // distinct finding URLs checked per scan
	accessProbeWorkers = 4                // concurrent probes
	accessProbeBudget  = 60 * time.Second // wall-clock cap for the whole pass
)

// markAuthRequired records, per finding, whether its URL needs the login by
// fetching each distinct URL with and without the session. Scoring then gives
// PR:L only to findings behind the login. The pass is best effort: URLs over
// the limit or past the budget stay unchecked (nil), which scoring treats as
// login-gated.
func markAuthRequired(ctx context.Context, findings core.Findings, cookie string, headers map[string]string, insecure bool) {
	if cookie == "" && len(headers) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, accessProbeBudget)
	defer cancel()

	base := func() *vigilhttp.Client {
		return vigilhttp.NewClient().WithInsecure(insecure).WithTimeout(15 * time.Second)
	}
	authed := base().WithHeaders(headers).WithCookies(cookie)
	anon := base()

	byURL := map[string][]*core.Finding{}
	var urls []string
	for _, f := range findings {
		if f == nil || f.URL == "" {
			continue
		}
		if _, seen := byURL[f.URL]; !seen {
			if len(urls) == accessProbeLimit {
				continue
			}
			urls = append(urls, f.URL)
		}
		byURL[f.URL] = append(byURL[f.URL], f)
	}

	var (
		wg   sync.WaitGroup
		jobs = make(chan string)
	)
	for range accessProbeWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range jobs {
				required, ok := session.AccessRequired(ctx, authed.Get, anon.Get, u)
				if !ok {
					continue
				}
				for _, f := range byURL[u] {
					v := required
					f.AuthRequired = &v
				}
			}
		}()
	}
	for _, u := range urls {
		jobs <- u
	}
	close(jobs)
	wg.Wait()
}
