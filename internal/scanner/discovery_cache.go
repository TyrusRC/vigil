package scanner

import (
	"context"
	neturl "net/url"

	"github.com/TyrusRC/vigil/internal/discovery"
)

// discoverOnce runs the discovery pipeline for the first target of an origin and
// hands the same result to every later target on that origin.
func (s *InternalScanner) discoverOnce(ctx context.Context, targetURL string) (*discovery.DiscoveryResult, error) {
	origin := originOf(targetURL)
	if origin != "" {
		if cached, ok := s.discoveryByOrigin.Load(origin); ok {
			return cached.(*discovery.DiscoveryResult), nil
		}
	}
	result, err := s.discoveryPipeline.Run(ctx, targetURL)
	if err == nil && result != nil && origin != "" && ctx.Err() == nil {
		s.discoveryByOrigin.Store(origin, result)
	}
	return result, err
}

func originOf(rawURL string) string {
	u, err := neturl.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
