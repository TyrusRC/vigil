// Package zap runs OWASP ZAP (Apache-2.0, https://www.zaproxy.org) as a part of
// a scan: it starts a pinned ZAP release headless, drives it over its local API,
// and turns its alerts into findings.
//
// ZAP never talks to a target itself. Every request goes through Proxy, which
// applies the scan's scope, rate limit and allowed methods, and ZAP is only used
// after a probe request has shown that its traffic arrives there.
package zap
