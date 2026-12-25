# vigil — context-aware web vulnerability scanner

[![Go Version](https://img.shields.io/github/go-mod/go-version/TyrusRC/vigil)](go.mod)
[![Go Report Card](https://goreportcard.com/badge/github.com/TyrusRC/vigil)](https://goreportcard.com/report/github.com/TyrusRC/vigil)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![GitHub last commit](https://img.shields.io/github/last-commit/TyrusRC/vigil)](https://github.com/TyrusRC/vigil/commits/main)
[![Issues](https://img.shields.io/github/issues/TyrusRC/vigil)](https://github.com/TyrusRC/vigil/issues)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

A Go-native, CLI web-application security scanner that combines **113
context-aware native detectors**, **OWASP ZAP in every scan**, **8 further
tool integrations**
(SQLMap, Dalfox, Commix, Nikto, WPScan, Katana, Feroxbuster, and an opt-in
Nuclei binary) with
**smart auto-dispatch**, a **Nuclei-compatible template engine with full
protocol parity**, a **headless-browser pool** for DOM- and origin-aware
checks, and a **native SAST engine** (secret scanning, SCA, config
audits). Findings are mapped to OWASP **WSTG**, **Top 10 (2025)**, **API
Security Top 10**, and compliance frameworks (**PCI DSS**, **HIPAA**,
**SOC 2**).

`vigil scan https://target.com` works with **zero flags** — smart
defaults auto-detect the target's tech stack, API spec, SPA framework,
and choose the right detectors and tools. Rich inline TUI with colored
severity badges, progress bars, and evidence per finding in interactive
terminals; plain headless output for CI/CD and automation (`--headless`).

vigil focuses on the categories Nuclei templates structurally cannot
reach — stateful business-logic bugs, two-identity IDOR/BOLA, race
conditions over raw HTTP/2 frames, postMessage origin validation,
authenticated cache deception, and more — while reusing the upstream
Nuclei community template store for everything Nuclei already does
well.

> **Status:** pre-1.0. Detector defaults and the CLI surface may still
> shift between minor versions — pin a tag or commit if you depend on
> exact behavior.

### Highlights

- **Multi-technique SQL injection** — error-based, boolean-blind, UNION-based (binary-search column detection, multi-DB fingerprint), response-differential (catches custom JSON error wrappers), time-based blind, **error-differential** (status-code change on metacharacter), and **CTE bypass** (WITH clause evades WAFs that block UNION SELECT — MySQL 8+, PostgreSQL, MSSQL, SQLite, Oracle). Location-aware: works on query, JSON body, XML body, path, header, and cookie params. Length-ratio similarity catches table-heavy differentials that set-based Jaccard misses.
- **OpenAPI-first API scanning** — YAML + JSON spec parsing, requestBody property extraction, sibling body-param injection (sends all fields so multi-field endpoints reach the SQL layer), per-endpoint method + URL routing.
- **Command injection** — output-pattern detection (Linux + Windows), time-based blind, and **error-differential** (status-code change on command separators `;`, `|`, `` ` ``). Catches blind CMDI where output is suppressed.
- **Code injection detection** — raw eval()/exec() detection via arithmetic probes (catches Python eval, Node vm, Ruby eval) alongside template-engine SSTI.
- **XXE with body replacement** — for XML-accepting endpoints, sends the full DOCTYPE + entity declaration as the request body with the correct element name from the API schema.
- **XSS with executable-context verification** — reflected XSS payloads are checked for unencoded dangerous characters (`<`, `>`, `"`, `'`) at the reflection point. Filters out HTML-encoded reflections that appear reflected but are not executable.
- **Link-crawling discovery** — BFS crawl of same-origin pages (default 30), runs all 17 discoverers on each page. Finds form params, hidden inputs, and endpoints on subpages that a root-only fetch misses. Form `action` attributes are resolved to correct endpoint URLs. Query params from crawled link URLs are extracted at zero HTTP cost.
- **JS endpoint extraction** — parses `fetch()`, `axios.post()`, `$.ajax()`, and `$.post()` patterns in inline and external JavaScript to discover POST body params with JSON content type. Catches SPA/AJAX endpoints invisible to HTML-only discovery.
- **Reflected-parameter brute-forcer** — probes a list of common param names on the root page: a longer one in batches via GET, a shorter one via POST form-urlencoded and JSON. Names that may change state (`logout`, `reset`, `confirm`, …) are sent only with `--no-default-excludes`. Detects hidden params via value reflection or body-size change.
- **Content-type negotiation** — during param classification, if form-urlencoded POST returns 500, automatically retries with JSON. Tags the param so all subsequent probes use the correct encoding.
- **Type-aware sibling defaults** — multi-field forms send realistic values for sibling params (numeric IDs, email format, password format, booleans) instead of a generic "test" that fails validation.
- **Body-first parameter priority** — body params with semantic names (username, password, email, id) are tested first; single-letter JS query noise tested last. Ensures the most injectable params get tested even under time constraints.
- **Parallel detector pipeline** — configurable param concurrency (default 5) and per-param detector concurrency (default 3). Param cap (default 200) prevents multi-hour scans on large apps.
- **Smart tool dispatch** — native detectors find injection points in seconds, then automatically launch focused tool runs (sqlmap with `--dbms` hint, dalfox with `--param` targeting) for deep exploitation. No user interaction needed. Autonomous mode runs core tools (sqlmap, dalfox, nikto, nuclei) at full strength in parallel.
- **Stored XSS** — full inject → crawl → match → confirm workflow
- **Native SAST** — `vigil sast ./src` for secret scanning, dependency CVEs (OSV.dev), and config security
- **Form auto-submission** — smart crawl discovers pages behind form gates (`--submit-forms`)
- **Auto template discovery** — loads `~/nuclei-templates` + `~/.local/share/vigil/custom-nuclei-templates/templates` by default. Override with `--templates` or `VIGIL_TEMPLATES` env.
- **Nuclei template parity** — 20 headless actions, file / workflow / code templates, unsafe-raw (smuggling), pipeline (HTTP/2 desync), interactsh OOB polling
- **AI finding triage** — Haruspex adjudication scores each finding's "real vs noise" probability
- **WAF bypass payloads** — per-class evasion variants: SQLi (inline comments `UN/**/ION`, NBSP `%a0` whitespace, hex encoding, CTE WITH clause, scientific notation, whitespace alternatives, double URL encoding), SSRF (octal/hex/decimal/IPv6 IP encoding, DNS rebinding, Unicode IDNA), LFI (null byte, UTF-8 overlong, backslash), XSS (unicode normalization NFKC, SVG onload, event handler injection). Long-payload padding pushes injection past WAF body inspection limits (8KB AWS WAF, 128KB Cloudflare).
- **SPA catch-all detection** — two-layer detection (URL-level + per-parameter) prevents false positives on CDN-served SPAs (Lovable, Vercel, Netlify). Probes 3 random paths and compares body hashes before running injection detectors.
- **OpenAPI/Swagger exposure detection** — probes 9 standard documentation paths (`/docs`, `/redoc`, `/openapi.json`, `/swagger.json`, `/swagger-ui.html`, `/api/docs`, etc.) to flag publicly accessible API specifications.
- **API overexposure detection** — compares list vs detail endpoint field counts; flags when a detail view returns >1.5× the fields of the list view with sensitive field names (userId, email, token, admin).
- **Type confusion detection** — sends boolean, JSON, array, and negative values to integer-looking parameters; flags server 500 errors that indicate unhandled input type coercion.
- **Supabase/Firebase key extraction** — discovers anon keys and project URLs in JS bundles; adds the REST API schema endpoint as a parameter for downstream RLS detection.
- **Finding deduplication** — `MergeSameRoot()` collapses duplicate findings with the same root cause on one origin into one finding with affected URLs, eliminating the 43× "Web Cache Deception" noise seen on large targets. When duplicates collide on the dedup key, the survivor is chosen by severity first (a Critical is never dropped for a higher-confidence Low), then confidence, then verified status.
- **Burp-style evidence** — every finding carries the real wire-format HTTP exchange: the exact request (request line + all headers incl. `Cookie` + body) and the response (status line + all headers incl. multi-value `Set-Cookie` + body), captured from the actual traffic and shown side-by-side like Burp's proxy history. Header/cookie/CSP/exposure findings that run no payload are backfilled from the recorded baseline exchange for that URL rather than a synthetic stub.
- **Null-byte path traversal** — probes `%2500.md` extension bypass on sensitive file paths (catches Juice Shop–style `.bak` file disclosure).
- **Prometheus /metrics detection** — flags exposed Prometheus and Spring Boot actuator endpoints with internal service data.
- **Cache-Control CSP stripping** — detects `no-cache="content-security-policy"` that strips CSP from Chromium's disk cache (CDN proxy bypass class).
- **Admin path coverage** — WebLogic console, Tomcat Manager, JBoss admin, OSGi Felix, plus standard admin/debug paths.
- **Sensitive file types** — detects .kdbx (KeePass), .key, .pem, .p12, .jks, SSH keys, and SQL backups in directory listings.
- **No destructive SQL** — no payload drops tables. `--safe` also leaves out checks that store data, lock accounts, load the target or contact third parties
- **Incremental results** — findings flush to disk after each scan phase, so early results survive if a later phase times out
- **Web console, full API & MCP** — `vigil web` opens a multi-page console (dashboard, targets, scans, live triage, reports, compliance, settings) backed by an authenticated JSON API that exposes every feature; `vigil mcp` serves the same operations to AI agents over the Model Context Protocol. Live findings stream as they arrive (including from external tools — nikto, sqlmap, dalfox, nuclei), the detail pane renders References / OWASP Top 10 + API Top 10 / affected URLs / Burp-style request+response side-by-side, the compliance tab shows a per-control pass/fail table (not raw JSON), and a one-click **Rerun** button relaunches a scan with the saved config

---

## Table of contents

- [Why vigil](#why-vigil)
- [Quickstart](#quickstart)
- [Installation](#installation)
- [Usage](#usage)
- [Detection coverage (DAST)](#detection-coverage-dast)
- [Static analysis (SAST)](#static-analysis-sast)
- [Web dashboard & API](#web-dashboard--api)
- [MCP server](#mcp-server)
- [Headless / two-identity probes](#headless--two-identity-probes)
- [External tool integrations](#external-tool-integrations)
- [CI/CD integration](#cicd-integration)
- [How vigil compares](#how-vigil-compares)
- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Development](#development)
- [Contributing](#contributing)
- [Security policy](#security-policy)
- [License](#license)

---

## Why vigil

A scanner is only as good as the categories it can express. Nuclei is
excellent at fingerprint / CVE / regex-on-response checks, but it has
no JavaScript runtime, no session model, and no way to compare
behavior across two authenticated identities. vigil fills exactly that
gap:

- **Two-identity IDOR / BOLA.** Probe the same URL with two different
  auth states and report when user A's response leaks to user B.
- **Race conditions** with H/1 last-byte synchronisation and H/2
  single-packet bursts (CVE-2023-44487-style raw-frame control).
- **Web cache deception** with optional unauthenticated replay
  verification.
- **Authenticated postMessage origin probe** that dispatches a
  synthetic `MessageEvent` from an attacker origin and watches which
  DOM/storage sinks the page's listeners mutated.
- **Smuggling, JWT cryptanalysis, OAuth/OIDC, GraphQL introspection,
  OpenAPI spec runner, second-order injection** — all stateful,
  multi-request flows.
- **Location-aware payload dispatch** (`SendPayloadAt`): JSON body,
  multipart, XML, path segment, header, and cookie injection points
  discovered by the auto-discovery pipeline are tested in the right
  transport, not silently shoved into the query string.

vigil executes Nuclei-format templates with its **own native engine** (no
Nuclei binary needed). The external `nuclei` binary is **off by default**;
pass `--nuclei` to run it too. Findings from every engine are merged by
canonical bug identity (vulnerability class + normalised URL + parameter),
so the same bug found by a native detector, a template and sqlmap is
reported once, with `metadata.detected_by` listing each engine.

---

## Quickstart

```sh
# install
go install -v github.com/TyrusRC/vigil/cmd/vigil@latest

# scan — just give it a target, vigil handles the rest
vigil scan https://example.com

# scan a codebase for secrets and vulnerable dependencies
vigil sast ./my-project
```

---

## Installation

### `go install` (recommended, Linux / macOS / Windows)

```sh
go install -v github.com/TyrusRC/vigil/cmd/vigil@latest
```

Needs Go; the module checksum database verifies the download. Make sure
`$(go env GOPATH)/bin` is on your `PATH`.

### Prebuilt binary (no Go needed)

Download the `vigil-<os>-<arch>` file for your system from the
[releases page](https://github.com/TyrusRC/vigil/releases), check it against
`checksums.txt`, and put it on your `PATH`.

### Updating

```sh
vigil update           # download, verify and install the latest release
vigil update --check   # only report whether a newer version exists
```

vigil also prints a one-line notice, at most once a day and only in an
interactive terminal, when a newer release is out. Set `VIGIL_NO_UPDATE_CHECK=1`
to turn that off. Release binaries are built by pushing a `v*` tag (see
`.github/workflows/release.yml`).

**Signed releases.** `checksums.txt` is itself signed with Ed25519
(`checksums.txt.sig`), by a private key that exists only as a GitHub Actions
secret — never in this repository, never on a maintainer's machine after
generation. The matching public key is embedded in the `vigil` binary
(`internal/update/signature.go`). `vigil update` verifies the signature before
trusting the checksum listing at all: matching the checksum alone only proves
the downloaded binary matches `checksums.txt`, not that `checksums.txt` itself
is genuine, so a release whose files were substituted by anyone with
repository or CI access but not the signing key is refused rather than
silently installed.

### From source

```sh
git clone https://github.com/TyrusRC/vigil.git
cd vigil
make build       # produces ./bin/vigil
make install     # optional: install into $GOBIN
```

### Docker

```sh
docker build -t vigil .
docker run --rm vigil scan https://example.com
```

### Requirements

- **Go 1.26+** to build from source.
- *(optional)* a Chromium-based browser for DOM-aware detectors and
  the postMessage probe — `go-rod` auto-downloads one on first use,
  or pass `--chrome-path` to use a system binary.
- **OWASP ZAP**, a part of every scan: `vigil tools install zap`, plus Java 17+
  on `PATH` or in `JAVA_HOME`. See [OWASP ZAP](#owasp-zap).
- *(optional)* `nuclei` and/or `sqlmap` on `PATH` to enable the
  external-tool wrappers. vigil degrades gracefully when they are
  missing.

---

## Usage

```sh
vigil scan https://example.com
```

That's it. Vigil auto-detects the tech stack, discovers parameters, picks
the right detectors, and runs them. No flags needed for a standard scan —
the defaults cover OWASP Top 10, API injection, business logic, and more.

Every scan's findings, tool runs (with raw output) and JSON/HTML reports are stored in one SQLite database, `~/.vigil/vigil.db` (override with `--db`). No per-scan directory is created. Browse it with `vigil history`, `vigil history show <id>`, `vigil history report <id> --format html` `vigil history delete <id>`, and `vigil history checklist <id> --dir <checklist checkout>` to export a pass/fail/manual assessment against the security-industry-standards-checklist (CSV or JSON).
Real-time findings appear in the terminal as they're discovered.

```sh
# multiple targets
vigil scan -l targets.txt

# scan a codebase (SAST)
vigil sast ./src

# CI/CD gate — fail the build on high+ findings
vigil scan "$TARGET" --fail-on high --format sarif --output-dir report

# headless mode for automation (no colors, no progress bar)
vigil scan --headless https://example.com
```

<details>
<summary>Advanced flags (authentication, proxy, tuning)</summary>

### Targets

- positional argument: `vigil scan https://example.com`
- target list file: `vigil scan -l targets.txt`
- piped from stdin: `cat targets.txt | vigil scan`

### Authentication & transport

| Flag | Description |
|---|---|
| `-H, --header KEY:VAL` | Custom request header (repeatable) |
| `--cookie STRING` | `Cookie:` header value |
| `-A, --user-agent UA` | Custom User-Agent for ALL scanner traffic |
| `--proxy URL` | Proxy URL (HTTP CONNECT honored — Burp Suite friendly) |
| `-k, --insecure` | Skip TLS verification (needed when Burp/MitM uses its own CA) |
| `-d, --data STRING` | POST body (form-urlencoded by default) |
| `-X, --method METHOD` | HTTP method (default `GET`) |
| `--login-url URL` | Login page URL for form-based authentication |
| `--login-user USER` | Login username |
| `--login-pass PASS` | Login password (prefer `VIGIL_LOGIN_PASS` env var) |
| `--login-headless` | Use headless browser for login (SPAs, JS-rendered forms) |
| `--login-success STRING` | Marker string in post-login response confirming success |

### Scan shaping

| Flag | Description | Default |
|---|---|---|
| `-t, --timeout DURATION` | Total scan timeout | `30m` |
| `-c, --concurrency N` | Concurrent tools | `3` |
| `--profile NAME` | Scan profile (`quick`, `normal`, `thorough`) | |
| `--level 1-5` | SQLMap-style level | `1` |
| `--risk 1-3` | SQLMap-style risk | `1` |
| `--templates DIR` | Nuclei-style template dir/file; **repeatable** — pass once per path to load the default store and custom templates together (e.g. `--templates ~/nuclei-templates --templates ~/custom-nuclei-templates`) | |
| `--api-spec URL` | OpenAPI/Swagger JSON; runner exercises every endpoint | |
| `--safe` | Leave out checks that store data, lock accounts, load the target or contact third parties, and all external tools except OWASP ZAP, which is then limited to GET requests. Wins over other flags. Payloads are still sent; use `--profile passive` for a read-only scan | off |
| `--stored-xss` | Enable stored XSS detection (auto at `--level 3+`) | off |
| `--submit-forms` | Submit discovered forms during crawl to find gated pages | off |
| `--format LIST` | Output formats: `json`, `html`, `markdown`, `csv`, `sarif`, `junit`, `gitlab` (comma-separated) | `json` |
| `--fail-on SEVERITY` | Exit code 2 when findings meet or exceed this severity | |
| `--fail-on-new` | Gate only on findings absent from `--baseline` | off |
| `--baseline FILE` | Previous scan JSON; diff-only for incremental scanning | |

### Template decision engine (the Jev pattern)

Rank the loaded templates by relevance to the target's detected tech before the
run — the "Jev for nuclei" idea. Env-driven, opt-in, two backends:

| Env | Effect |
|---|---|
| `VIGIL_DECIDE=1` | Enable the decision engine (deterministic tech-tag ranking, no key). |
| `AI_GATEWAY_API_KEY` | Use TypeSafe **Jev** via Vercel AI Gateway (`POST /v1/evaluate`, calibrated per-template relevance). Enables the engine on its own; falls back to deterministic on any gateway error. |
| `VIGIL_DECISION_BASE_URL=http://127.0.0.1:PORT` | Use a **self-hosted** decision engine (e.g. Haruspex / OpenJev) on loopback — same `/v1/evaluate` contract, selected **keyless** (the key authenticates the remote gateway only). Enables the engine on its own. |
| `VIGIL_DECIDE_TOP=N` | Run only the N most relevant templates (operator cap to cut the firehose). Default `0` = order only, no drop. |
| `VIGIL_DECISION_MODEL` / `VIGIL_DECISION_BASE_URL` | Override the model id / gateway base URL (defaults `typesafe-ai/jev` / `https://ai-gateway.vercel.sh`). |

Disabled by default — the template set is untouched unless you opt in.

### Scope & rate (DAST)

Scope is **ON by default**: traffic is restricted to the target host(s) and
session-destroying paths (`/logout`, `/delete-account`, …) are skipped, so a scan
never wanders off-target. Every outbound request is gated at the HTTP client and
out-of-scope redirects are returned unfollowed. Cross-host detectors (cloud,
subdomain-takeover, the npm registry) and OOB callbacks use a separate unscoped
client, so they still reach their infrastructure. Use `--no-scope` to disable, or
`--scope-host` to broaden.

| Flag | Description | Default |
|---|---|---|
| `--no-scope` | Disable scope entirely (request any host) | off (scope on) |
| `--scope-host HOST` | Override the scoped hosts (repeatable; `*.example.com`) | target host(s) |
| `--include-path RE` | Only request paths matching one of these regexps (repeatable) | |
| `--exclude-path RE` | Never request paths matching these regexps (exclude wins) | |
| `--no-default-excludes` | Keep session-destroying paths (`/logout`, `/delete-account`, …) in scope | off |
| `--rate N` | Cap outbound requests per second across the whole scan | unlimited |

### Out-of-band server

Blind checks use the public interactsh servers. To keep callback data on your
own infrastructure, point vigil at a
[self-hosted interactsh server](https://github.com/projectdiscovery/interactsh):

```sh
export VIGIL_OOB_TOKEN=...   # only if the server requires a token
vigil scan --oob-server oob.example.com https://target.example
vigil web  --oob-server oob.example.com
```

| Setting | Where |
|---|---|
| Server | `--oob-server` (`scan`, `web`, `mcp`) or `oob_server:` in the config file; the flag wins |
| Token | `VIGIL_OOB_TOKEN` or `oob_token:` in the config file; the env var wins. There is no flag |

- A bare host means `https`. A URL may not carry credentials, a path or a query.
- The TLS certificate must be valid. Redirects and the https-to-http fallback
  are not followed. A token over `http` is accepted for loopback only.
- If the server cannot be used, the scan stops with an error. vigil never falls
  back to the public servers.
- `oob_token` is not sent to a different server given with `--oob-server`.
- A `vigil.yaml` in the working directory is loaded automatically, so check the
  one in a directory you did not create: its `oob_server` receives the callbacks.
  `VIGIL_OOB_TOKEN` is never sent to a server named only by such a file; name it
  with `--config` or `--oob-server`.
- An external `nuclei` run (`--nuclei`) uses the server only when no token is
  set, and does not verify its certificate. With a token, `nuclei` runs without
  OOB testing.
- `web` and `mcp` take the server at start-up only; API requests cannot set it.
- `--no-oob`, `--safe` and profiles without OOB leave OOB off.
- Built-in Nuclei-style templates still fill `{{interactsh-url}}` with the
  literal placeholder `interact.sh`; they do not use this server.

### Session keep-alive

When a login is performed (`--login-*`), the session is polled during the scan
and re-authenticated on logout, so authenticated probes do not silently become
unauthenticated.

| Flag | Description | Default |
|---|---|---|
| `--session-check-url URL` | Authenticated-only URL polled for logout | first target |
| `--session-check-interval D` | Poll cadence | `1m` |

`--login-success` doubles as the authenticated marker.

### Resume

| Flag | Description |
|---|---|
| `--checkpoint FILE` | Record per-target progress so an interrupted scan can resume |
| `--resume FILE` | Skip already-scanned targets and carry their findings forward |

### Output

| Flag | Description |
|---|---|
| `--json` | Print the JSON report on stdout and nothing else there; with `--output-dir` the files are written as well |
| `--html` | HTML report to stdout (shorthand for `--format html`) |
| `--format LIST` | Comma-separated: `json`, `html`, `markdown`, `csv`, `sarif`, `junit`, `gitlab` |
| `--output-dir PATH` | Output directory for report files |
| `--no-redact` | Keep cookies, tokens and passwords in reports (masked by default) |
| `-v, --verbose` | Verbose progress on stderr |
| `--verify` | Re-test each finding to confirm (reduces false positives) |

### JSON report

`vigil version --json` prints the version, commit and report `schema_version`.
Fields a consumer should rely on:

| Field | Meaning |
|---|---|
| `schema_version`, `engine.version`, `engine.commit` | Report format and the build that wrote it |
| `complete` | `false` when some planned checks did not run or finish. A finding missing from an incomplete report may still exist |
| `stop_reason` | `interrupted`, `target_unreachable`, `time_limit`, `error`, `tool_missing`, `parameter_limit` or `unknown` (a stored scan) |
| `targets[]` | The same per target: `url`, `status` (`complete`, `incomplete`, `not_scanned`), `stop_reason`, `pages`, `errors`, `untested_parameters` |
| `scan_result.findings[].fingerprint` | Same bug, same value on every run; `id` is random |
| `scan_result.findings[].class` | Machine id of the finding type; `type` is display text |

An incomplete scan still exits with code 0; read `complete`.

### Two-identity IDOR / BOLA

| Flag | Description |
|---|---|
| `--auth-a-cookie STRING` | Cookie header for identity A (the "victim") |
| `--auth-b-cookie STRING` | Cookie header for identity B (the "attacker") |
| `--auth-a-header KEY:VAL` | Per-identity-A header (repeatable) |
| `--auth-b-header KEY:VAL` | Per-identity-B header (repeatable) |
| `--idor-url URL` | Override URL for the cross-identity probe |

### External tools

| Flag | Description |
|---|---|
| `--skip LIST` | Turn off detector classes, comma-separated (`--skip csrf,cors`); `--list-detectors` shows the names |
| `--speed slow\|normal\|fast` | One-word speed preset; `--rate` and `--request-timeout` override it |
| `--max-cpu N` | CPU cores the scan may use (default: half). The scan also runs at low priority and pauses requests while machine CPU is above 85% (`--no-load-guard` disables; Linux and macOS) |
| `--nuclei` | Also run the external Nuclei binary (off by default; the native template engine already runs Nuclei templates) |
| `--nuclei-tags LIST` | Tag filter forwarded to Nuclei (`cve,rce`) |
| `--nuclei-severity LIST` | Severity filter (`high,critical`) |

### Finding more to test

| Flag | Description |
|---|---|
| `--content-discovery` | Request a built-in list of common paths (`--content-wordlist FILE` replaces it) and scan the ones that exist. GET only |
| `--archive-urls` | Also scan URLs that Wayback Machine, Common Crawl, OTX and URLScan have recorded for the target host (`--archive-sources` picks). Sends the host name to those services; parameter values are replaced; off under `--safe` |

### Running Nuclei templates with the Nuclei engine

`vigil templates` runs signed templates with the embedded Nuclei engine, one
protocol per run, and writes matches as Nuclei JSON lines.

```bash
vigil templates --templates ./nuclei-templates --level standard --error-log errors.jsonl https://app.example.com
vigil templates --templates ./nuclei-templates --protocol ssl -l hostports.txt
```

`--level` is `light` (exposures, technologies), `standard` (adds CVEs),
`maximum` or `custom` (every vetted HTTP directory, with `--severity` and
`--tags`). Unsigned templates never run; set `NUCLEI_USER_CERTIFICATE` to trust
your own. Templates that are intrusive by id, tag or content, leave the target,
or need an out-of-band server (without `--oob-server`) are left out. Redirects
are not followed.

`light` and `standard` send only GET and HEAD requests; `--allow-post` adds the
templates that also POST, which `maximum` and `custom` always run. POST can
change data on the target. Templates whose paths are excluded (`--exclude-path`,
logout and the like), as written or with their payload values, are left out, as
are those with paths that cannot be checked (payload files, extracted values).

A run is incomplete (`complete: false` in `--summary`, non-zero exit) when the
engine rejects a selected template or, over `http`, gives up on a target after
errors or gets no answer from it.

### OWASP ZAP

[OWASP ZAP](https://www.zaproxy.org) (Apache-2.0) runs in every scan, next to
vigil's own checks. Without ZAP or Java 17+ the scan says so and is reported as
incomplete (`stop_reason: tool_missing`).

```sh
vigil tools install zap                    # pinned release, SHA-256 checked, into ~/.vigil/zap
vigil tools install zap --from ZAP_2.17.1_Core.zip   # offline; same check
```

| Flag | Description |
|---|---|
| `--no-zap` | Scan without ZAP on purpose; the scan can then be complete. `--internal-only` does this too |
| `--zap-dir DIR` | ZAP installation (default `$VIGIL_ZAP_DIR`, else `~/.vigil/zap`) |
| `--zap-memory MB` | Java heap limit, 512-4096 (default 1024); the process uses about 300 MB more |

| Scan | ZAP does | Methods |
|---|---|---|
| `--profile passive` | follows links and inspects the answers; no attacks | GET, HEAD |
| `--safe` | also attacks query parameters and paths. No forms, and no rules that send a body or make the target contact others | GET, HEAD |
| default | more rules; none stores data or loads the target | + OPTIONS |
| `--submit-forms` | also fills in and attacks forms | + POST |

- ZAP reaches targets only through a proxy inside vigil, and does not start
  scanning until a probe request has arrived there. The proxy allows only the
  scheme and port of the targets (and HTTPS on 443 for a target on port 80), on
  the target hosts and `--scope-host`. It applies `--exclude-path` and the rate
  limit, and refuses links and forms that delete, revoke, disable, log out and the
  like (unless `--no-default-excludes`, which `--safe` overrides).
- Cookies, headers and other credentials you configure go to the exact scheme,
  host and port of a target only, not to other hosts in scope.
- Each host stays at the address it had first, so a DNS answer that changes during
  the scan has no effect. **`--proxy` turns this off**: that proxy then resolves
  the names, and must refuse internal addresses itself.
- ZAP's own port on loopback is a proxy that other programs on the machine can
  connect to; ZAP cannot turn that off. vigil refuses everything that comes in
  there, so nobody can use your session through it.
- ZAP sends at most 30 requests per second (10 with `--safe` or without
  attacks), within the scan's `--rate`. It stops after an hour (20 minutes without
  attacks) and the scan is then
  incomplete.
- Its API listens on loopback with a random key. Updates and telemetry are off,
  and its files are deleted when the scan ends or is stopped. If vigil is killed
  with `kill -9`, the next scan deletes them.
- Ctrl-C stops all requests at once and keeps what ZAP had found. A second Ctrl-C
  exits immediately, but still ends ZAP and deletes its files.
- The API, dashboard and MCP server take `safe`, `no_zap` and
  `no_default_excludes` in a scan's `config`.
- The Docker image and the GitHub Action contain ZAP and Java.
- Findings have `tool: zap`. One that vigil also found is merged into vigil's
  finding, with `zap` in `metadata.detected_by`.
- Not run, because the proxy or rate limit would make them wrong or they are not
  safe: Heartbleed, cloud metadata, time-based, persistent XSS, denial of service
  and Log4Shell rules. `--data` requests and API definitions are not passed to ZAP.
- `--skip` and `--test` turn ZAP's rules for those classes off or on; a class
  without ZAP rules is named in a warning. ZAP cannot test only certain
  parameters, so with `--param` it does not attack and only follows links and
  inspects the answers.

### Headless / DOM

| Flag | Description |
|---|---|
| `--chrome-path PATH` | Explicit Chrome/Chromium binary |
| `--storage-inj` | Enable client-side storage injection probes |
| `--no-postmessage` | Disable the postMessage origin-validation probe |

The SPA crawl captures XHR/fetch endpoints (via CDP network events) and
client-side routes registered through the History API (pushState/replaceState/
popstate), not just static anchors — so dynamic API surface is discovered.

### Per-detector toggles

Turn detector classes off with one flag, `--skip <name>[,<name>...]`:

```sh
vigil scan --skip csrf,cors https://example.com
vigil scan --list-detectors      # every class and whether it runs by default
```

An unknown name is an error that tells you to use `--list-detectors`, so a typo
never leaves a detector silently on. The old per-detector `--no-<name>` flags
still work but are hidden from `--help`; `--no-scope`, `--no-oob`,
`--no-discovery` and `--no-default-excludes` remain documented.

Aggressive probes are **opt-in** (mutate state or send heavy traffic):

`--rate-limit`, `--redos`, `--h2-reset`, `--mass-assign`,
`--proto-pollution-server`.

`--nvd-api-key KEY` (or `NVD_API_KEY` env) raises the NVD CVE lookup
limit from ~5 to ~50 requests / 30 seconds for the JS-dependency
detector.

</details>

---

## Detection coverage (DAST)

113 native detectors mapped to OWASP WSTG / Top 10 / API Top 10 / CWE.
Each finding ships with all four mappings plus CVSS v4.0 scoring.

### Injection
SQLi (**error-based + boolean-blind + UNION-based + time-based + stacked
+ out-of-band**), XSS (reflected + **stored** via inject-crawl-confirm +
DOM-based + blind/OOB), CMDi (error + time + OOB), SSTI (multi-engine —
Jinja2 / Twig / Freemarker / Velocity / Mako / Smarty / ERB / Java),
CSTI, NoSQL (error + boolean + time), LDAP, XPath, XXE (error + blind/OOB),
JNDI / Log4Shell, SSI, XSLT, SAML (XSW + comment injection), email-header,
CSV / formula, log injection, HTML / CSS / DOM-clobber injection.

### File handling
LFI (with PHP wrappers), RFI, file upload (MIME / double-ext /
null-byte bypass).

### Server-side
SSRF with cloud-metadata for AWS / Azure / GCP / Alibaba / Tencent /
IBM / Oracle / IPv6, HTTP request smuggling, **HTTP/2 desync**,
**HTTP/2 advanced (CONTINUATION flood)**, **HTTP/3 desync**, race
conditions (H/1 last-byte sync + H/2 single-packet), HTTP/2 rapid-reset
(CVE-2023-44487, opt-in), second-order injection, deserialization,
**padding oracle**.

### Auth & access
JWT cryptanalysis (alg=none / RS→HS / embedded JWK / kid traversal /
lifetime / weak-secret dict), **JKU abuse**, OAuth/OIDC discovery audit,
**OAuth flow testing**, **two-identity IDOR / BOLA**, single-identity
IDOR with numeric / UUID / hex mutation, **BAC (broken access control)**,
**403 bypass** (path normalization + verb tamper + header tricks), CORS,
mass-assignment with re-fetch verification, CSRF, **session fixation**,
**session lifecycle** (timeout / concurrent / invalidation), **MFA bypass**,
**password reset flow audit**, **PHP type-juggling auth bypass**,
**long-password DoS**, **SameSite cookie analysis**, **cookie tossing**.

### Cache
Web cache deception with unauth-replay verification, web cache
poisoning via unkeyed-header reflection, **cache key manipulation**.

### Headers / protocol
Security headers, open redirect, CRLF, header injection,
host-header reflection, WebSocket (CSWSH / reflection),
Server-Sent Events auth, gRPC reflection, TLS configuration,
reverse-tabnabbing, **XS-Leaks**, **ESI injection**, **X-Frame-Options /
clickjacking**.

### Config / exposure
Sensitive file exposure, cloud misconfig, subdomain takeover,
DOM clobbering, server-side prototype pollution (opt-in), HPP,
admin / debug path probe, content-type confusion, stack trace / debug
info, **data exposure**, **webhook signature validation**.

### API surfaces
OpenAPI spec runner (auth-bypass + undocumented verbs), **OpenAPI
semantic analysis**, API version enumeration, ORM expansion / over-fetch,
rate-limit burst probe (opt-in), GraphQL (introspection / alias batching /
depth bomb / field suggestion / **advanced injection**).

### DOM-aware (headless)
DOM-XSS, client-side prototype pollution, DOM-based open redirect,
client storage injection, **postMessage origin validation**,
**CSPT (client-side path traversal with JS taint tracking)**.

### Supply chain
JS dependencies parsed from `<script src>` queried against
[NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities),
**dependency confusion** manifest leak, **subdomain takeover**.

### Modern / niche
LLM prompt injection, ReDoS timing probe (opt-in), insecure-token
entropy / sequential-id detector, **DNS rebinding**.

### Out-of-band
Blind detection via shared
[interactsh](https://github.com/projectdiscovery/interactsh) callback
server — XXE, SSRF, CMDI, RFI, XSS (blind), second-order all participate.

---

## Static analysis (SAST)

```sh
vigil sast [path] [flags]
```

vigil includes a native static-analysis engine for source-code and
configuration auditing. It runs independently of the DAST scanner and
produces findings in the same unified format.

### Secret scanning

15 pre-compiled regex patterns detect hardcoded credentials in source
files: AWS access keys, AWS secret keys, GitHub / GitLab / Slack / Stripe /
Google / Heroku tokens, JWTs, private keys (`-----BEGIN ... PRIVATE KEY-----`),
generic API keys and passwords in config, and database connection strings
(MongoDB / PostgreSQL / MySQL / Redis / AMQP). Evidence is auto-redacted in
findings.

### Software Composition Analysis (SCA)

Parses 8 manifest formats — `package.json`, `package-lock.json`, `go.mod`,
`requirements.txt`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`,
`pom.xml` — and queries the [OSV.dev](https://osv.dev/) batch API for known
CVEs. Findings include CVE IDs, severity, affected version ranges, and fix
versions.

### Configuration security

Detects security issues in common config files: secrets in `.env` files,
`Dockerfile` running as root (no `USER` directive), `docker-compose.yml`
with `privileged: true` or `network_mode: host`, `nginx.conf` with
`server_tokens on`.

### Flags

| Flag | Description | Default |
|---|---|---|
| `--secrets-only` | Run only secret scanning | off |
| `--sca-only` | Run only dependency CVE scanning | off |
| `--config-only` | Run only config security checks | off |
| `--exclude-dirs LIST` | Skip directories (comma-separated) | `vendor,node_modules,.git` |
| `--concurrency N` | Concurrent file scanning workers | `10` |
| `--fail-on SEVERITY` | Exit code 2 on findings at or above this severity | |
| `--format LIST` | Output formats (`json`, `html`, `markdown`, `csv`) | `json` |
| `--output-dir PATH` | Write reports to this directory | |

---

## Web dashboard & API

```sh
vigil web [flags]
```

Start the HTTP server and open the bundled web console in your default
browser. The console is a multi-page SPA — Dashboard, Targets, Scans, scan
detail (live findings triage, reports, compliance) and Settings — backed by a
JSON API that exposes **every** scanner feature. The same API also drives the
MCP server, so a human (browser), a script (REST) and an agent (MCP) all use
one control surface. `vigil web --no-open` doubles as a headless API server.

**Scan detail view** is designed for triage: live findings stream over SSE as
they arrive (external tools included), sidebar groups by severity or by
endpoint (two-pass clustering: `(URL, param)` first, then `(URL, type)` for
leftover singletons), and the detail pane is Burp-style side-by-side
request/response with keyboard nav (`j`/`k`, `/`, `1`-`3`, `r` reviewed, `f`
false-positive, `y` copy URL, `c` copy as Markdown). Each finding surfaces
every classification axis it carries — CWE, OWASP WSTG, OWASP Top 10, OWASP
API Top 10, CVSS score + vector, References (clickable), and affected URLs
when `MergeSameRoot` clustered a repeated root cause across pages. The
Compliance tab renders a per-control pass/fail table (expand a failing row to
see the findings that implicate it) instead of raw JSON. A **Rerun** button
on the scan header relaunches the same target with the saved config.

The New Scan and Settings screens drive the **complete** scan configuration
from the browser — profile, per-detector on/off/auto for every detector,
authenticated scanning and the two-identity IDOR probe, template and API-spec
imports, custom headers, and intensity/crawl tuning — so nothing is CLI-only.

| Flag | Description | Default |
|---|---|---|
| `--port N` | Listen port | `8080` |
| `--listen ADDR` | Bind address; `localhost` binds loopback on both IPv4 and IPv6 | `localhost` |
| `--api-key KEY` | Bearer token for API authentication (also `VIGIL_API_KEY` env) | auto-generated |
| `--no-auth` | Disable API authentication entirely (trusted isolated hosts only) | `false` |
| `--state-file PATH` | Persist scans/targets/settings to disk so they survive a restart | in-memory |
| `--no-open` | Don't open a browser (headless / server use) | `false` |

Authentication is **on by default**: if no `--api-key`/`VIGIL_API_KEY` is set,
a random key is generated, printed once, and baked into the opened browser URL
(`?key=…`). The SPA reads it and sends it as a bearer token; SSE and report
downloads carry it as a query param.

### Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Health check (no auth) |
| `GET` | `/api/version` | Server name and version (no auth) |
| `POST` | `/api/scans` | Create a scan (`{"target":"…","config":{…}}`) |
| `GET` | `/api/scans` | List scans (paginated: `?offset=0&limit=25`) |
| `GET` | `/api/scans/{id}` | Scan status + summary |
| `DELETE` | `/api/scans/{id}` | Cancel a running scan |
| `GET` | `/api/scans/{id}/progress` | Live progress |
| `GET` | `/api/scans/{id}/findings` | Findings of a completed scan |
| `GET` | `/api/scans/{id}/events` | Server-Sent Events: live findings |
| `GET` | `/api/scans/{id}/report?format=` | Download report (json, sarif, html, markdown, csv, …) |
| `GET` | `/api/scans/{id}/compliance?framework=` | Assess against pci-dss, hipaa or iso-27001 |
| `POST` | `/api/scans/{id}/findings/{fid}/fp` | Mark/clear a finding as a false positive |
| `GET` | `/api/profiles` | Scan profiles |
| `GET` | `/api/config/defaults` | Controllable detector names + profiles |
| `GET` | `/api/tools` | External tools and their availability |
| `GET`/`PUT` | `/api/settings` | Default scan config applied to new scans |
| `GET`/`POST` | `/api/targets` | List / create saved targets |
| `DELETE` | `/api/targets/{id}` | Remove a saved target |
| `POST` | `/api/targets/{id}/scan` | Scan a saved target |

The `config` object in a scan request mirrors the full scanner configuration:
transport (rate, concurrency, timeout, headers, cookie, user-agent, method,
TLS), scope, auth/identity, crawl, templates, and a `detectors` map that
toggles any detector by short name (unknown names are rejected).

### Security

- Binds to loopback (`localhost`, both IPv4 and IPv6) by default — pass
  `--listen 0.0.0.0` to expose externally (requires an API key).
- Authentication is required by default; every endpoint except `/api/health`
  and `/api/version` requires the key (constant-time comparison). `--no-auth`
  opts out for a trusted isolated host.
- Scan targets are validated: `http`/`https` only, private/loopback IPs
  rejected (SSRF protection with IPv6-mapped IPv4 normalization).
- Concurrent scans are limited to 3 by default; the job store evicts the
  oldest completed jobs after 1000 entries.

## MCP server

```sh
vigil mcp [--state-file PATH]
```

Expose vigil's control surface over the [Model Context
Protocol](https://modelcontextprotocol.io) so MCP-speaking agents can drive
scans. `vigil mcp` serves over **stdio** (an agent spawns the process); a
running `vigil web` also serves the same tools over **streamable HTTP** at
`/mcp`, behind the same API key. Both transports are thin wrappers over the
REST service, so there is no behavioural drift between them.

Tools: `scan_start`, `scan_status`, `scan_list`, `scan_findings`,
`scan_report`, `scan_cancel`, `list_profiles`, `config_defaults`,
`scan_attack_map`, `scan_threat_model`, `list_tools`, `compliance_assess`,
`fp_mark`, `target_list`, `target_scan`. `scan_findings` returns findings most
urgent first, each with `priority` (fix-now/soon/backlog/info), `risk`, `class`,
`location`, `impact` and `fix`, so an agent can triage without parsing the report.
Point `--state-file` at the same file a `vigil web` uses to share scan state
between them.

### Sessions

Vigil logs in once and keeps the session alive for the whole scan: it polls an
authenticated-only URL (`--session-check-url`, default the first target) and
logs in again when the app drops it. Add `--save-session NAME` to keep the
cookies and headers at the end of the scan (the latest ones, after any
re-login), and `--session NAME` to start the next scan from them:

```sh
vigil scan https://app.example.com --login-url https://app.example.com/login \
  --login-user admin --login-pass '...' --save-session app
vigil scan https://app.example.com --session app          # no new login
vigil session list | show app | rm app
```

Saved sessions live in `~/.vigil/sessions` (owner-only files), hold no
password, and are bound to their host: using one against another host is
refused. A saved session that no longer looks logged in produces a warning
at the start of the scan. An explicit `--cookie` or `-H` overrides the saved
value. Scans that ran authenticated score CWE-based findings with `PR:L`, but
only those whose URL needs the login: after the scan vigil fetches each finding
URL with and without the session, so a flaw on a public page keeps `PR:N`.

**Encrypted at rest.** Session files are sealed with AES-256-GCM. The key is
`~/.vigil/session.key` (created on first save, mode 0600), or a passphrase in
`VIGIL_SESSION_KEY` if you prefer to keep no key file. **Back the key up**:
`vigil session key` prints its path and fingerprint. Without it saved sessions
cannot be read and you log in again; nothing else is lost.

**Login flags plus `--session`.** If the saved session still works, the login is
skipped and the flags are kept only to log in again when the app drops you.

**Tokens that expire or rotate.** Refreshed at the session-check interval and
after a re-login, and fetched once before the first request:

| Flag | Meaning |
|---|---|
| `--token-url URL` | POST endpoint issuing a bearer token (login or refresh call) |
| `--token-body JSON` | Request body for it |
| `--token-path PATH` | Dotted path of the token in the response (default `access_token`) |
| `--token-header NAME` | Header that carries it (default `Authorization`, sent as `Bearer <token>`) |
| `--csrf-url URL` | Page that exposes the current CSRF token |
| `--csrf-header NAME` | Header for it (default `X-CSRF-Token`) |
| `--csrf-pattern RE` | Regexp whose first group is the token (default: meta `csrf-token` or a hidden csrf/token input) |

### Default-credentials probe

`--default-creds` tries a short list of well-known pairs (`admin`/`admin`,
`admin`/`password`, `root`/`root`, ...) against `--login-url`. Off by default —
it submits real login attempts — and requires `--login-url` to be set. A
control attempt with credentials invented for the scan is always tried first;
if the login form accepts that too (it can't tell success from failure), no
finding is reported, so a form that logs everyone in either way is not
mistaken for one that leaks a specific weak password.

```sh
vigil scan https://app.example.com --login-url https://app.example.com/login --default-creds
```

### Reading a finding

Every finding in the JSON report carries a `reproduce` field: a single-quoted,
paste-safe `curl` command that replays the request which exposed the issue, so
you can confirm it without vigil. Internal detector ids are shown as readable
titles, and the end-of-scan summary lists finding types that repeat (for
example `Missing Security Header x10`) so they do not bury the rest. The
findings themselves are never merged or dropped.

---

## Headless / two-identity probes

Two capabilities deserve special call-out because they are
structurally beyond Nuclei templates:

### `postMessage` origin probe
Navigates a target in a real browser, dispatches a synthetic
`MessageEvent` claiming an attacker origin, then diffs DOM / storage
sinks. Listeners that mutated `innerHTML` / `location` / `localStorage`
/ `sessionStorage` / `documentCookie` without validating
`event.origin` are reported with severity graded by which sink
was reached.

```sh
vigil scan --no-postmessage=false https://app.example.com/
```

### Two-identity IDOR / BOLA
Constructs two HTTP clients carrying distinct auth state and probes
the same URL with each. When identity B's response carries a body
similar (Jaccard ≥ 0.85) to identity A's private response — and
contains sensitive-data markers — emit a Critical finding. Otherwise
High when the unauthorised access is confirmed, Medium when only the
application precondition is observed.

```sh
vigil scan https://api.example.com/v1/users/42 \
  --auth-a-cookie "session=alice" \
  --auth-b-cookie "session=bob"
```

---

## External tool integrations

vigil ships 113 in-process detectors plus external tool wrappers. The
**smart dispatcher** runs tools automatically based on what the native
detectors discover — no manual tool selection needed.

**Two modes run together:**
- **Autonomous** — core tools (SQLMap, Dalfox, Nikto) always run (Nuclei only with `--nuclei`)
  at full strength with their own crawl and parameter mining. WPScan runs
  when WordPress is detected.
- **Focused** — when the native scanner confirms a vulnerability, the
  dispatcher launches a pinned tool run on that exact parameter with
  context hints (e.g., `sqlmap -p username --dbms=PostgreSQL`). Focused
  mode is additive — it never replaces autonomous.

| Tool | Status | Purpose | Dispatch |
|---|---|---|---|
| **Built-in template engine** | native | Nuclei-compatible: all protocols, unsafe-raw, pipeline, interactsh OOB, 20 headless actions | Always |
| **Nuclei** | wrapped, opt-in | Upstream community templates (15,000+) + DAST fuzzing (`-dast`) | Only with `--nuclei` |
| **SQLMap** | wrapped | Deep SQLi with `--crawl --forms --smart` | Always + focused with `--dbms` hint |
| **Dalfox** | wrapped | XSS scanning with param mining and DOM analysis | Always + focused with `--param` |
| **Nikto** | wrapped | Web server misconfig, outdated software, sensitive files | Always (autonomous) |
| **WPScan** | wrapped | WordPress plugin/theme/core CVEs | When WordPress detected |
| **Commix** | wrapped | OS command injection exploitation | Thorough + focused |

`vigil tools list` shows availability and version. `vigil tools check`
runs a health check. Missing binaries are not fatal — the scan proceeds
without them. Install tools to expand coverage.

---

## CI/CD integration

The CLI already carries everything a pipeline needs: distinct exit codes
(`0` clean, `1` operational error, `2` the `--fail-on` severity gate was
met), `sarif`/`junit`/`gitlab` report formats, and `--baseline`/
`--fail-on-new` for incremental (diff-only) scanning. Reports land as
`<output-dir>/vigil-report.<ext>` (`.sarif`, `.xml` for JUnit,
`.gitlab.json` for GitLab's code-quality format).

**GitHub Actions** — use the packaged action (`action.yml` at the repo
root). It builds vigil from `Dockerfile` on first use (no external image
registry needed) and uploads the SARIF report to code scanning automatically:

```yaml
- uses: actions/checkout@v4
- uses: TyrusRC/vigil@main
  with:
    target: https://staging.example.com
    profile: normal
    fail-on: high
    format: sarif,junit
```

**GitLab CI / Jenkins / Azure DevOps** — no plugin needed; call the binary
directly and point the platform's own report-ingestion step at
`vigil-report.xml` (JUnit) or `vigil-report.gitlab.json` (GitLab
code-quality):

```sh
vigil scan "$TARGET_URL" --format junit --output-dir report --fail-on high
```
A non-zero exit (1 or 2) fails the stage the normal way — `sh`/`script`
steps already propagate it, so no wrapper plugin is required.

**Incremental scanning** (any CI system) — cache the previous run's JSON
report as a pipeline artifact and gate only on *new* findings:

```sh
vigil scan "$TARGET_URL" --format json,junit --output-dir report \
  --baseline previous-report/vigil-report.json --fail-on-new --fail-on high
```

---

## How vigil compares

| Capability | vigil | Nuclei | Burp Suite Pro | Acunetix |
|---|:---:|:---:|:---:|:---:|
| **Injection classes** | 113 native detectors + 12 tools | 20+ (template) | 15+ native | 52 PerScheme |
| **Auth / access testing** | IDOR/BOLA, BAC, 403 bypass, JWT, OAuth, MFA, session lifecycle | Template-only | Extensions | Basic |
| **Protocol attacks** | Smuggling, HTTP/2 desync, H/2 rapid-reset, H/3, race conditions | Partial | Good | Minimal |
| **Client-side / DOM** | postMessage, CSPT taint, DOM clobber, XS-Leaks, prototype pollution | Partial | Good | Good (DeepScan) |
| **API testing** | GraphQL (introspection + DoS + injection), OpenAPI semantic, ORM leak | Templates | API scanning | 7 API checks |
| **Tool orchestration** | Smart dispatch: auto sqlmap/dalfox/commix with DBMS hint | None | Extensions | None (monolith) |
| **Template ecosystem** | Built-in engine + Nuclei 15K+ | 15,000+ community | BApp Store | None |
| **SAST** | Secrets + SCA + config | File templates only | None | SCA add-on |
| **AI finding triage** | Haruspex adjudication | None | None | None |
| **Smart defaults** | Zero-flag scanning, auto-detect API spec/SPA/tech | Manual config | Wizard | Profile-based |
| **CI/CD** | SARIF, JUnit, GitLab, GitHub Action, baseline diff | Good | Plugin | Good |
| **Authenticated scanning** | Form + headless login, session keepalive | Headers only | Macro recorder | LSR recorder |
| **IAST** | Sink-confirmation sensors (PHP/Node/Python) via `vigil iast` | None | None | AcuSensor |
| **Cost** | Free (Apache 2.0) | Free (MIT) | $449/yr | $4,495+/yr |

### Unique to vigil

- **Smart tool orchestration** — native detectors find injection points
  in seconds, then auto-dispatch sqlmap/dalfox/commix with the exact
  parameter and DBMS hint. No manual tool selection or flag tuning.
- **Zero-flag scanning** — `vigil scan <url>` auto-detects API specs
  (OpenAPI/Swagger), SPA frameworks (React/Angular/Vue), and tech stack.
  Enables the right detectors, crawl mode, and tools automatically.
- **Coverage summary** — every scan reports what was tested and what was
  skipped (and why), so the result is never silently incomplete. It lists
  parameters that were not tested (cut by a per-tier limit or not reached
  before the time limit), says when the scan ended at its time limit, and
  prints a next-step command (`-t 30m` or `--param NAME`).
- **One time limit** — `-t` is the total run time and includes `--verify`:
  verification gets up to a fifth of it (max 3 minutes) up front.
- **Breadth first** — the highest-yield detectors (sqli, xss, cmdi, ssrf, lfi,
  ssti, nosql, redirect) run on every parameter before the long tail of
  detectors runs on body parameters, so a time limit cuts the least valuable
  work first.
- **Fair scheduling** — parameter injection may use 60% of the scan time, so
  URL-level checks (headers, cookies, exposure, TLS) always get their turn;
  a parameter shared by several crawled pages is queued once.
- **CVSS v4.0** — findings without an external score get a v4.0 vector and
  score from the [go-cvss](https://github.com/pandatix/go-cvss) library.
  Scores supplied by NVD or nuclei are kept as they are.
- **AI-based finding triage** (Haruspex) — per-finding "real vs noise"
  probability scoring, reducing manual triage.
- **Two-identity IDOR/BOLA** as a first-class, native capability.
- **Session keepalive with auto-reauth** — detects logout via canary
  URL and re-authenticates.
- **17-source parameter auto-discovery** — forms, cookies, headers,
  JSON body, path segments, JS storage, XML body, robots/sitemap, HTML
  comments, JS routes, multipart, OpenAPI, GraphQL introspection,
  reflected-param brute-force, JS fetch/axios/jQuery extraction, and
  link query params. All run per crawled page (BFS, default 30 pages).
- **Body-first param priority** — body params (username, password, email)
  tested first; JS noise and headers tested last. Ensures injectable
  params are reached even under time constraints.
- **40+ framework-specific weak secrets** — Flask, Django, Express,
  Rails, Laravel, Tornado, Yii2, Play, Spring Boot, Next.js cookie/JWT
  secret brute-force.
- **Acunetix-derived payloads** — math-based boolean differential
  (`5*5=25 vs 5*5=26`), XOR sysdate MySQL time-based, PostgreSQL
  SELECT-match time-based.

---

## Architecture

```mermaid
flowchart LR
    CLI -->|targets + config| AutoConfig[Auto-Config]
    AutoConfig -->|detect API spec, SPA, tech| Scanner
    CLI -->|paths| SAST[SAST engine]
    Scanner --> Discovery[Discovery · 17 sources + link crawler]
    Discovery --> Params[(Parameters)]
    Scanner --> Detection[113 native detectors]
    Detection --> HTTP[HTTP client · scope · throttle]
    Detection --> Headless[Headless pool · go-rod]
    Detection --> OOB[Interactsh OOB]
    Detection -->|injection candidates| Dispatcher[Smart Dispatcher]
    Scanner --> Templates[Nuclei template engine]
    Dispatcher -->|autonomous| Tools[SQLMap · Dalfox · Nikto]
    Dispatcher -->|focused -p param --dbms| SQLMap[SQLMap]
    Dispatcher -->|focused -p param| Dalfox[Dalfox / Commix]
    Templates -->|HTTP · DNS · File · Headless · Workflow| HTTP
    Scanner --> Tools[External tools]
    Tools --> SQLMapBin[sqlmap]
    Detection --> Verify[Verification]
    Verify --> Haruspex[Haruspex AI triage]
    Haruspex --> OWASP[OWASP + compliance mapper]
    SAST --> Secrets[Secret scanner]
    SAST --> SCA[SCA · OSV.dev]
    SAST --> Config[Config auditor]
    OWASP --> Reporter
    SAST --> Reporter
    Reporter --> JSON & HTML & SARIF & CSV
```

The DAST orchestrator dispatches in five phases:

1. **Discovery** — enumerate every injectable surface from 13 sources
   (forms, cookies, headers, JSON, XML, multipart, paths, JS storage,
   comments, JS routes, OpenAPI, GraphQL introspection, robots/sitemap).
2. **Parameter-injection** — for each discovered parameter, run only
   the detectors that make sense for its `Location` (query/body/path/
   header/cookie/storage). `SendPayloadAt` dispatches into the
   correct transport.
3. **URL-level** — IDOR, two-identity BOLA, CORS, smuggling, race,
   cache deception, postMessage probe, JWT, OAuth, GraphQL, the
   OpenAPI runner, and ~40 more, all in parallel goroutines.
4. **Stored XSS** (opt-in) — inject canaries, crawl, match reflections,
   confirm with real payloads.
5. **OOB** — poll interactsh callbacks to confirm blind cases (XXE,
   SSRF, CMDI, XSS, second-order).

Post-scan: **verification** re-tests findings, then **Haruspex AI triage**
annotates each with a "real vs noise" probability.

---

## Project layout

```
cmd/vigil/                        CLI entry point (Cobra)
internal/
  api/                           HTTP JSON API server (vigil web)
  auth/                          Form + headless login, session capture
  checkpoint/                    Scan resume / checkpoint persistence
  compliance/                    PCI DSS / HIPAA / SOC 2 mapping
  core/                          Finding, Target, Severity, Parameter
  crawl/                         State-aware BFS crawler with form submission
  decision/                      Haruspex / Jev template-relevance + finding triage
  detection/<module>/            110+ per-detector packages (one per category)
  discovery/                     Auto-discovery pipeline (13 sources)
  headless/                      Rod-backed browser pool + 20 headless actions
  http/                          HTTP client with location-aware payload dispatch
  owasp/                         WSTG / Top-10 / API-Top-10 mappers
  payloads/                      Risk-gated payload data per category
  reporting/                     JSON / HTML / Markdown / CSV / SARIF / JUnit reporters
  sast/                          Native SAST engine (secrets, SCA, config)
  scanner/                       DAST scan orchestration
  scope/                         URL scope policy (host + path rules)
  scoring/                       CVSS v4.0 scoring (go-cvss)
  session/                       Session keepalive with auto-reauth
  templates/                     Nuclei-compatible template engine (full parity)
  tools/                         External tool wrappers (sqlmap, nuclei)
  verification/                  Finding re-test verification
  webui/                         Embedded SPA dashboard
data/                            Wordlists and fingerprints
web/                             Dashboard source (React)
```

Source files are kept under 500 lines; refactor when a file grows
past it.

---

## Development

```sh
make build              # produce bin/vigil
make test               # unit tests
make test-short         # skip integration / network-bound tests
make test-race          # tests with -race
make test-cover         # coverage report
make test-integration   # requires sqlmap / nuclei / ffuf binaries
make test-e2e           # end-to-end scans
make lint               # golangci-lint
make fmt                # go fmt + gofumpt
make vet                # go vet
make security           # gosec
make check              # fmt + vet + lint + security + race  (run before PR)
make bench              # benchmarks
```

### Contributing detector tests

This project follows **strict TDD** (CLAUDE.md). Write the failing
test first; never add production code without a covering test. New
detectors should:

- Live under `internal/detection/<module>/` with `detector.go`,
  `detector_test.go`, `doc.go`.
- Implement the same shape as existing detectors (constructor takes
  `*internal/http.Client`, `Detect(ctx, target, opts)` returns
  `*DetectionResult`).
- Map each finding to `WSTG-…`, `A0X:2025`, optional `APIX:2023`, and
  the relevant CWE via `Finding.WithOWASPMapping`.
- Be wired into `internal/scanner/runner_url.go` (URL-level) or
  `internal/scanner/runner_param.go` (parameter-level), and gated
  behind an `Enable<X>` flag in `InternalScanConfig`.

---

## Contributing

Issues and pull requests are welcome.

1. **Fork** and create a feature branch (`feature/<short-name>` or
   `fix/<short-name>`).
2. **Write tests first** — every PR must keep `make check` green and
   uphold the 80%+ coverage threshold for security-critical
   packages (`internal/detection/`, `internal/http/`).
3. **One detector per PR** keeps reviews tractable.
4. **No co-author trailers other than yourself**; don't reference
   AI tools in commit messages.
5. **Conventional Commits** (`feat:`, `fix:`, `refactor:`, `test:`,
   `docs:`, `chore:`) — see `git log` for in-repo style.

Run `make check` locally before opening a PR.

---

## Roadmap

### In progress
- **Headless crawl for SPAs** — full headless-browser crawl with
  client-side route discovery for React/Angular/Vue applications
- **Coverage tracking** — record every (endpoint, param, detector) tuple
  tested and surface untested areas in the coverage summary

### Planned
- **Proof-based scanning** — multi-round verification: DAST detection →
  replay confirmation → OOB callback → stored-XSS revisit → IAST
  sink confirmation. Each layer raises confidence.
- **Session maintenance loop** — auto-detect logout and re-authenticate
  during long scans (framework exists via `--login-*` + `--session-check-url`)
- **Incremental scanning** — diff against a prior scan, report only new
  findings, skip endpoints that haven't changed
- **Tech-to-CVE correlation** — map detected tech stack + version to
  known CVEs (4,717 fingerprints extracted from Acunetix DB available)

---

## Security policy

vigil is a defensive security tool. **Use it only against systems you
own or have explicit written authorisation to test.** Unauthorised
scanning is illegal in most jurisdictions.

If you find a security issue *in vigil itself* (not in a target), open
a private GitHub Security Advisory rather than a public issue.

---

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE)
for the full text.
