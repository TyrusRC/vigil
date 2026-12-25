# Changelog

## Unreleased

### Added
- `vigil templates` runs signed Nuclei templates with the embedded Nuclei engine (v3.11.1): `http`, `dns` and `ssl`, scan levels, deny lists by id, tag and content, rate limit, JSON lines and error log in Nuclei's format. The `light` and `standard` levels send GET and HEAD only unless `--allow-post` is given.
- `--content-discovery` (with `--content-wordlist`) and `--archive-urls` (with `--archive-sources`) add scan targets. Archive lookups are off under `--safe`.
- Parameter names that may change state (`logout`, `reset`, `confirm`, ...) are guessed only with `--no-default-excludes`.
- Hidden query parameters are probed in batches against a longer list; the state crawl reads sitemaps and frame sources; directory listings are reported.
- OWASP ZAP is a part of every scan, also with `--safe` (then without attacks). All its traffic goes through a proxy in vigil that enforces scope, methods and rate limit. `vigil tools install zap` installs the pinned release after checking its SHA-256; Java 17+ is needed.
- OWASP ZAP is a part of every scan, also with `--safe` (then attacks use GET requests only, without forms). All its traffic goes through a proxy in vigil that enforces scope, methods and rate limit. `vigil tools install zap` installs the pinned release after checking its SHA-256; Java 17+ is needed.
- `safe` and `no_zap` in the scan `config` of the API, dashboard and MCP server.
- The Docker image and the GitHub Action contain OWASP ZAP and a Java 21 runtime, both pinned by checksum.
- `--no-zap`, `--zap-dir` (`VIGIL_ZAP_DIR`) and `--zap-memory`.
- ZAP follows `--skip` and `--test` with its rules; with `--param` it does not attack, as it cannot be limited to parameters.
- `stop_reason: tool_missing`: a scan without ZAP is incomplete unless `--no-zap` or `--internal-only` is given.
- `--oob-server <host or URL>` on `scan`, `web` and `mcp`, and the `oob_server` config key, use a self-hosted interactsh server for out-of-band testing. Its token comes from `VIGIL_OOB_TOKEN` or the `oob_token` config key. A server that cannot be used stops the scan; there is no fallback to the public servers.
- `web` and `mcp` accept `--config`, and read `oob_server` / `oob_token` from it or from a `vigil.yaml` in the working directory.

### Removed
- The arjun, ghauri and tplmap wrappers (no longer maintained) and the gau wrapper (replaced by `--archive-urls`).

### Changed
- `--no-oob`, `--safe` and profiles without OOB also pass `-no-interactsh` to an external `nuclei` run (`--nuclei`).
- With a custom OOB server, `nuclei` gets the server only when no token is set, because it does not verify the certificate; with a token it runs without OOB testing.

## v0.1.1 - 2026-12-24

### Fixed
- Path probes no longer land after the target's query or fragment (`/search?q=a/c99.php`), which reported missing files as exposed. Affects sensitive file exposure, IIS tilde, GraphQL endpoint discovery, API over-exposure, password reset, `{{BaseURL}}/...` in templates and Nikto finding URLs.
- Sensitive file exposure probes the target's directory (`/app/index.php` probes `/app/`) and ignores answers that look like the response for a random, non-existent file.

## v0.1.0 - 2026-12-24

### Added
- JSON report: `schema_version`, `engine`, `complete`, `stop_reason` and `targets[]` with the status, errors and untested parameters of each target.
- Findings have a stable `fingerprint` and a machine-readable `class`.
- `--safe` leaves out checks that store data, lock accounts, load the target or contact third parties, and all external tools. The browser then loads nothing outside the scope and is never downloaded.
- `--no-redact` keeps credentials in reports.
- `vigil version --json`.

### Changed
- `--json` always prints the report on stdout, also with `--output-dir`. Other output goes to stderr.
- Credentials are masked in reports, the scan database, exported issues and AI triage. Report files are readable by their owner only (0600, new directories 0700).
- Findings are merged within one origin only, and parameter findings only on the same path, so a scan of several hosts or pages can list more findings than before.
- A CVE is reported only when the detected version is in its affected range. Entries without a comparable version were removed.
- Every detector, start-up probe, verification request, native template and browser page now obeys the scope, rate limit, proxy, User-Agent and custom headers. Redirect hops and retries count towards the rate limit.
- With a proxy, checks that need a raw socket are skipped, because they cannot use it, and the scan is reported as incomplete.
- Without a usable Chrome or Chromium the browser checks cannot run and the scan is reported as incomplete. Turn them off with `--skip dom-xss,dom-redirect,client-proto-pollution,postmessage` if that is intended.
- An invalid `--proxy` or an unusable scanner configuration stops the scan. Before, the scan went on without the proxy.
- POST, PUT, PATCH and DELETE requests are no longer repeated after a connection error or 502-504.
- URL-level checks get up to 5 minutes per page when `--timeout` allows it (was 90 seconds).
- `--resume` scans pages again that were cut short.

### Removed
- `DROP TABLE` payloads.

### Fixed
- A host that stops answering is reported as `target_unreachable`, not as clean.
- The state crawl ran without the configured login, headers and User-Agent.
- Header payloads that cannot be sent no longer count as connection failures.
- The Docker image builds again (Go 1.26) and reports its version.
