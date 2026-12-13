package scanner

import (
	"context"
	"fmt"
	"net/url"
	"os"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/detection/auth"
	"github.com/TyrusRC/vigil/internal/detection/cloud"
	"github.com/TyrusRC/vigil/internal/detection/exposure"
	"github.com/TyrusRC/vigil/internal/detection/graphql"
	"github.com/TyrusRC/vigil/internal/detection/jndi"
	"github.com/TyrusRC/vigil/internal/detection/secheaders"
	"github.com/TyrusRC/vigil/internal/detection/subtakeover"
	tlsdetect "github.com/TyrusRC/vigil/internal/detection/tls"
)

// This file groups the classic OWASP-Top-10 URL-level probes:
// JNDI / sec-headers / file-exposure / cloud / subdomain-takeover /
// TLS / authentication / GraphQL / HTTP smuggling. The newer passive
// stages live in urldetectors_passive.go, the bank-driven parameter
// injectors in urldetectors_paraminject.go.

// testJNDI tests for JNDI/Log4Shell vulnerabilities.
func (s *InternalScanner) testJNDI(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing JNDI/Log4Shell on '%s'...\n", targetURL)
	}
	result, err := s.jndiDetector.Detect(ctx, targetURL, jndi.DetectOptions{
		MaxPayloads:      s.config.MaxPayloadsPerParam,
		IncludeWAFBypass: s.config.IncludeWAFBypass,
		Timeout:          s.config.RequestTimeout,
		TestHeaders:      true,
		TestParams:       true,
	})
	if err != nil || !result.Vulnerable {
		return nil
	}
	return result.Findings
}

// testSecHeaders tests for missing or insecure HTTP security headers.
func (s *InternalScanner) testSecHeaders(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing security headers on '%s'...\n", targetURL)
	}
	result, err := s.secHeadersDetector.Detect(ctx, targetURL, secheaders.DetectOptions{
		Timeout:             s.config.RequestTimeout,
		CheckRequired:       true,
		CheckOptional:       true,
		CheckInfoDisclosure: true,
	})
	if err != nil || !result.Vulnerable {
		return nil
	}
	return result.Findings
}

// testExposure tests for exposed sensitive files and directories.
func (s *InternalScanner) testExposure(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing sensitive file exposure on '%s'...\n", targetURL)
	}
	result, err := s.exposureDetector.Detect(ctx, targetURL, exposure.DetectOptions{
		Timeout:       s.config.RequestTimeout,
		ContinueOnHit: true,
	})
	if err != nil || !result.Vulnerable {
		return nil
	}
	return result.Findings
}

// testCloud tests for cloud storage misconfigurations.
func (s *InternalScanner) testCloud(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing cloud storage misconfigurations for '%s'...\n", targetURL)
	}
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil
	}
	result, err := s.cloudDetector.Detect(ctx, parsedURL.Hostname(), cloud.DetectOptions{
		Timeout: s.config.RequestTimeout,
	})
	if err != nil || !result.Vulnerable {
		return nil
	}
	return result.Findings
}

// testSubTakeover tests for subdomain takeover vulnerabilities.
func (s *InternalScanner) testSubTakeover(ctx context.Context) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing subdomain takeover (%d subdomains)...\n", len(s.config.Subdomains))
	}
	result, err := s.subTakeoverDetector.Detect(ctx, s.config.Subdomains, subtakeover.DetectOptions{
		Timeout: s.config.RequestTimeout,
	})
	if err != nil || !result.Vulnerable {
		return nil
	}
	return result.Findings
}

// testTLS tests for TLS/SSL vulnerabilities and misconfigurations.
func (s *InternalScanner) testTLS(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing TLS configuration on '%s'...\n", targetURL)
	}
	result, err := s.tlsAnalyzer.Analyze(ctx, targetURL, tlsdetect.AnalyzeOptions{
		Timeout:          s.config.RequestTimeout,
		CheckCertificate: true,
		CheckProtocol:    true,
		CertExpiryDays:   30,
		RequireHSTS:      true,
	})
	// Return whatever the analyzer reported: a cert that is merely close to
	// expiry produces a finding without marking the target Vulnerable.
	if err != nil || result == nil {
		return nil
	}
	return result.Findings
}

// testAuth tests for authentication vulnerabilities (default-credentials,
// user-enumeration, missing rate-limit).
func (s *InternalScanner) testAuth(ctx context.Context, loginURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing authentication on '%s'...\n", loginURL)
	}

	var findings []*core.Finding
	probes := []func(context.Context, string, auth.DetectOptions) (*auth.DetectionResult, error){
		s.authDetector.DetectDefaultCredentials,
		s.authDetector.DetectUserEnumeration,
		s.authDetector.DetectMissingRateLimit,
	}
	opts := auth.DetectOptions{Timeout: s.config.RequestTimeout}
	for _, probe := range probes {
		if result, err := probe(ctx, loginURL, opts); err == nil && result.Vulnerable {
			findings = append(findings, result.Findings...)
		}
	}
	return findings
}

// testGraphQL tests for GraphQL-specific vulnerabilities.
func (s *InternalScanner) testGraphQL(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing GraphQL vulnerabilities on '%s'...\n", targetURL)
	}

	opts := graphql.DetectOptions{Timeout: s.config.RequestTimeout}

	endpoints, err := s.graphqlDetector.DiscoverEndpoints(ctx, targetURL)
	if err != nil || len(endpoints) == 0 {
		// Fall back to probing the target itself.
		result, detectErr := s.graphqlDetector.Detect(ctx, targetURL, opts)
		if detectErr != nil || !result.IsGraphQL {
			return nil
		}
		return result.Findings
	}

	var findings []*core.Finding
	for _, endpoint := range endpoints {
		result, detectErr := s.graphqlDetector.Detect(ctx, endpoint, opts)
		if detectErr != nil || !result.IsGraphQL {
			continue
		}
		findings = append(findings, result.Findings...)
	}
	return findings
}

// testSmuggling tests for HTTP request smuggling vulnerabilities.
func (s *InternalScanner) testSmuggling(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Testing HTTP smuggling on '%s'...\n", targetURL)
	}
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil
	}
	target := parsedURL.Host
	path := parsedURL.Path
	if path == "" {
		path = "/"
	}
	results := s.smugglingDetector.Detect(ctx, target, path)

	var findings []*core.Finding
	for _, r := range results {
		if !r.Vulnerable {
			continue
		}
		finding := core.NewFinding("HTTP Request Smuggling", core.SeverityHigh)
		finding.URL = targetURL
		finding.Description = fmt.Sprintf("HTTP Request Smuggling (%s) detected with %.0f%% confidence",
			r.Type, r.Confidence*100)
		finding.Evidence = r.Evidence
		finding.Tool = "internal-smuggling"
		finding.Remediation = "Ensure consistent interpretation of Content-Length and Transfer-Encoding headers between frontend and backend servers."
		finding.WithOWASPMapping(
			[]string{"WSTG-INJT-15"},
			[]string{"A02:2025"},
			[]string{"CWE-444"},
		)
		findings = append(findings, finding)
	}
	return findings
}
