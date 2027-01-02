# rwaf Roadmap

Status as of v0.14.8 (2027-01-02).

## Completed in v0.14.8 — Honeypot Live Capture Pagination

- [x] **Server-side & Admin UI pagination (`src/honeypot.rs`, `src/admin.rs`,
  `admin-ui/app.js`, `admin-ui/styles.css`, `admin-ui/i18n.js`):** added
  `offset`/`limit`/`total_matched`/`has_more`/`summary` to
  `GET /api/honeypot/events` (default `limit` `20`), single-pass
  `events_page(...)` summary stats across all matching events, page-size
  selector (`15/25/50/100`), compact numbered pager with ellipsis, empty-search
  state, stale-response guard, and TR/DE translations (329 tests passing).

## Completed in v0.14.7 — CSP-Safe SVG Traffic Chart

- [x] **60-minute traffic chart (`admin-ui/app.js`, `admin-ui/styles.css`):**
  replaced inline `style="height:...%"` bars blocked by strict
  `Content-Security-Policy: style-src 'self'` with pure inline SVG `<rect>`
  bars (gridlines, hover tooltips, `max <peak>/min` axis scale, matching legend
  colors) and moved `chip.style.marginTop` into `.log-bot-chip` (zero inline
  styles across `admin-ui/`).

## Completed in v0.14.6 — Admin UI Table & Header Actions Layout Fix

- [x] **Table & panel-header alignment (`admin-ui/styles.css`,
  `admin-ui/app.js`):** scoped `.panel-head > div:not(.row-actions)` so header
  button groups stay horizontal; wrapped row action buttons in inner
  `div.row-actions` inside `<td class="col-actions">` across Observed Bots,
  Logs, Access Lists, and Admin Users tables; added `col-actions` headers and
  `.nowrap` on Observed Bots `Last seen`.

## Completed in v0.14.5 — Bot Classification, Telemetry & Policy Management

- [x] **Bot classification & policy (`src/bots.rs`, `src/state.rs`,
  `src/proxy.rs`, `src/logs.rs`, `src/metrics.rs`, `src/admin.rs`,
  `admin-ui/`):** pure-Rust `AhoCorasick` classifier (~100 signatures across
  8 categories: `ai_crawler`, `search_engine`, `social_preview`, `seo_crawler`,
  `monitoring`, `security_scanner`, `automation`, `empty_ua`) plus custom
  override rules checked first, live `ArcSwap` reload, bounded 256-bot
  telemetry, `allow`/`monitor`/`challenge`/`honeypot` (`bot_honeypot`)/`block`
  enforcement, `LogEntry`/CSV/`LogAnalytics` bot fields, Prometheus
  `rwaf_bot_requests_*` metrics, `GET`/`DELETE /api/bots/stats`,
  `POST /api/bots/test`, `/api/logs?bot_category=...`, dedicated
  `Bot Management` page (`#bots`) with 3 presets, custom rules editor, and
  User-Agent tester, plus 30 TR/DE translations.

## Completed in v0.14.2 — Built-in Honeypot Activity Capture & Live Inspector

- [x] **Honeypot activity capture (`src/honeypot.rs`, `src/proxy.rs`,
  `src/admin.rs`, `admin-ui/`):** bounded 500-event in-memory FIFO capture log
  for the built-in decoy server with realistic POST feedback
  (`DECOY_LOGIN_FAILED_HTML`), form-urlencoded and JSON credential extraction,
  16 KiB read / 2 KiB sanitized payload preview, `ConnectInfo` peer IP
  fallback, `X-Rwaf-Honeypot-Reason` forwarding and non-honeypot stripping,
  `GET`/`DELETE /api/honeypot/events` (RBAC/CSRF/audit), live Honeypot
  Activity UI with 5s auto-refresh, search, Inspect modal, and 31 TR/DE keys.

## Completed in v0.14.1 — Admin Console UX & Navigation Redesign

- [x] **Admin console redesign (`admin-ui/`):** collapsible grouped sidebar
  navigation (`Overview`, `Traffic & Routing`, `Edge Security`,
  `Configuration`) with inline SVG icons, persisted desktop collapse, mobile
  drawer, live host/certificate counts, slim topbar with breadcrumb,
  `Ctrl+K`/`⌘K` Quick Jump command palette, 6-tab hash-routed Settings with a
  sticky dirty-aware Save bar and auto-tab switch on validation error,
  clickable Dashboard stat cards, Cache mini stat grid, TR/DE translations, and
  4 UI bug fixes (`splitLines` scope, `toast` tone, `openModal`
  `content`/`onConfirm`/close button, Admin Users RBAC badge tone).

## Completed in v0.14.0 — Faz 4, HTTP Cache, Access Lists, RBAC, DNS-01 ACME & Honeypot Hardening

- [x] **Faz 4 — P2 & technical debt cleanup:** normalized honeypot
  `trap_paths` (including NUL-byte stripping) and race-free listener rebind,
  plus stripping spoofed `X-Rwaf-Honeypot` headers on real backend requests
  (`src/proxy.rs`, `src/honeypot.rs`); cooldown-safe `new_attacker_ip` alert
  tracking (`src/alerts.rs`); `LogStore::clear` generation counter +
  `db_write_lock` and low-count eviction in `AnalyticsState` (`src/logs.rs`);
  built-in ICAP server parity for body limits, compression, `Monitor` mode, and
  custom leak rules (`src/icap.rs`, `src/proxy.rs`); single WAF compilation in
  `Runtime::apply_locked` (`src/waf.rs`, `src/runtime.rs`); extracted
  `admin-ui/i18n.js` from `admin-ui/app.js`.
- [x] **HTTP response cache (`src/cache.rs`):** bounded pure-Rust in-memory
  `GET`/`HEAD` cache with `Cache-Control` (`s-maxage`/`max-age`/`private`/
  `no-store`), `Set-Cookie`/`Vary: *` bypass, per-host enable/TTL overrides,
  expiry + oldest eviction, `X-Rwaf-Cache` / `Age` headers, Prometheus metrics,
  and admin stats/purge UI (`/api/cache/stats`, `/api/cache/purge`).
- [x] **Reusable host & path access lists (`src/access_list.rs`):** ordered
  IP/CIDR `allow`/`deny` rules, Argon2 HTTP Basic Auth, `satisfy_any`,
  `pass_auth_header` stripping, `/api/access-lists` CRUD with hash redaction
  and in-use `409` protection, host/path assignment UI (EN/TR/DE).
- [x] **Multi-user admin RBAC (`Viewer` / `Operator` / `Admin`):** persisted
  `admin_users`, role-scoped sessions and endpoint enforcement, `/api/users`
  CRUD with last-Admin/primary/self guards and session revocation, header role
  badge, and Admin Users UI (EN/TR/DE).
- [x] **DNS-01 ACME wildcard automation (`src/acme.rs`):** single-label
  wildcard domain support under DNS-01, pure-Rust Cloudflare (auto zone lookup,
  TXT create/delete) and Webhook providers with guaranteed cleanup, redacted
  `api_token` handling, auto-`Dns01` selection for wildcards, and ACME DNS-01
  UI (EN/TR/DE).

## Completed in v0.13.6 — security hardening, reverse proxy core, WAF depth, and observability

- [x] **Faz 0 (Security & Correctness):** HTTP/2 upstream ALPN/h2c wiring, ICAP
  `RESPMOD` and compressed leak fixes, alerting secret redaction, multi-XFF and
  decompression hardening, strict single-label wildcard matching, bounded
  `temporary_bans`, CSV formula neutralization, persistent `SyslogTransport`,
  parallel `JoinSet` health checks, 4 MiB `/api/crs/import` limit, mandatory
  `SHA256SUMS.txt` verification in `src/update.rs`, and Windows task settings.
- [x] **Faz 1 (Reverse Proxy Core):** `HostType` (`proxy`/`redirect`/`block_404`),
  `force_https`, path-route URI rewriting, exact-first single-label wildcards,
  pending ACME recovery, `weighted_round_robin`/`least_connections`/`ip_hash`,
  passive 5xx circuit breaker, gzip/brotli compression, custom headers, and
  CORS preflight handling with EN/TR/DE admin UI.
- [x] **Faz 2 (Enterprise WAF Depth):** JA4H/TLS fingerprinting
  (`src/fingerprint.rs`), expanded normalization transforms, chained rules,
  structured JSON/XML/multipart inspection, 11 built-in WAF categories, CRS
  chains/`@pmFromFile`/`SecRuleRemoveById`/`SecRuleUpdateActionById`, scoped
  rate limits and brute-force auto-bans, Turnstile/hCaptcha challenge
  providers, custom leak rules, and live GeoIP reload (`POST /api/geoip/reload`).
- [x] **Faz 3 (Observability, Admin Ops & CI):** Prometheus `/metrics`
  (`src/metrics.rs`), W3C `traceparent` propagation, unified `rwaf-control`
  Tokio runtime, session TTL/cap/`Secure`/security headers, bounded `AuditLog`
  (`GET /api/audit`), `/healthz`, `/readyz`, password change, redacted backup
  and preserving restore, WAF dry-run tester (`POST /api/waf/test`), admin UI
  hash routing/expiry badges/ops panels, Windows CI, and `rustsec/audit-check`.

## Completed in v0.13.5 — built-in honeypot server

- [x] Embedded static decoy HTTP listener managed live from Admin → Honeypot
  (start/stop/rebind, status/hits/last hit, loopback default), selectable as
  honeypot target (`use_embedded`); external decoy support preserved.

## Completed

- **v0.7.0:** path-based routing, honeypot routing, backend TLS/mTLS/SNI,
  request header cleanup, trusted proxies, UUIDv4 request IDs, multi-upstream
  failover with timeouts, structured request logs (`reason`, `action`,
  `matched_rules`, `request_id`).
- **v0.8.0:** response protection — sanitized upstream `5xx` error pages and
  response body leak detection/masking (`response_body_filter`) for Luhn card
  numbers, API keys/JWTs, PEM private keys, stack traces and database errors;
  Settings UI (EN/TR/DE) for response protection.

## Completed in v0.9.0 (item 5 completion + item 6)

### Item 5: response protection completion

- [x] **`fail_to_proxy` custom error pages:** when the upstream cannot be
  reached, times out, or the proxy itself fails, return rwaf's own sanitized
  content-negotiated HTML/JSON error page (status preserved, `X-Request-Id`,
  security headers, `Cache-Control: no-store`) instead of Pingora's generic
  `respond_error` page.
- [x] **Compressed response inspection:** decode `gzip`/`x-gzip`, `br`, and
  `deflate` response bodies while streaming, inspect the decoded bytes for
  leaks, mask or monitor, and deliver decoded plain bytes with `Content-Encoding`
  and stale `Content-Length` removed. Unknown encodings are skipped without
  modifying the response encoding.

### Item 6: proxy operations completion

- [x] **HTTP health checks:** per-host optional HTTP health probe
  (`health_check_http`: `path`, optional `expected_status`, optional `host`
  header) using `GET` over HTTP (and HTTPS with rustls verified roots/custom CA
  + mTLS client cert). When unset, keep the existing TCP connect probe.
- [x] **File-based live reload:** watch the persisted state file (JSON or redb)
  and reload through `Runtime::reload_from_store()` (validate, rebuild, swap via
  `ArcSwap` without restarting). Support `SIGHUP` on Unix for an immediate
  reload. Invalid files are rejected and logged; the running configuration stays
  unchanged. Admin-originated writes are recognized and do not trigger a
  needless rebuild.

### Release tasks

- [x] Unit + live E2E tests for custom proxy error pages, gzip/br leak
  inspection, HTTP health checks and state-file/SIGHUP reload.
- [x] Update `README.md`, `AGENTS.md`, `CHANGELOG.md`, `roadmap.md`, bump
  version to `0.9.0`, run fmt/clippy/tests/JS checks, commit and release
  `v0.9.0`.

## Completed in v0.10.0 — Log Analytics + Alerting

- [x] **Log analytics backend/UI:** incremental action/reason/top-IP/top-rule/
  top-path/top-host aggregates and 60 one-minute buckets in `LogStore`, rebuilt
  from `logs.redb` on startup and exposed via `GET /api/logs` `analytics`;
  Admin Logs screen adds traffic chart, top lists, reason/Ip/host/status
  filters, CSV/JSON export, and row quick actions (Block IP, Allow IP,
  Exclude path).
- [x] **Alerting:** persisted `settings.alerting` with webhook + Telegram
  channels, block-burst threshold/window, watched reasons, new attacker IP,
  cooldown, async delivery, bounded alert history (`/api/alerts/history`), and
  test endpoint (`/api/alerts/test`); Settings → Alerting UI and EN/TR/DE
  translations.
- [x] **Dashboard traffic summary:** total/blocked/monitored cards and Recent
  attacks panel; `/api/status` exposes all log counters.
- [x] Unit, jsdom and live E2E tests, docs/changelog/version `0.10.0`.

## Completed in v0.11.0 — Admin-managed ACME settings

- [x] ACME email and optional directory URL persisted in `AppState.acme`,
  managed from Admin Settings → Let's Encrypt / ACME with live apply; legacy
  `config.json` `acme` block migrated once and explicit disable preserved.
- [x] `GET/PUT /api/acme/settings`, validation, disable via empty email,
  issuance/renewal read live `Runtime::acme_config()` without restart.
- [x] UI section + EN/TR/DE translations, config example updated, unit/jsdom/
  live E2E tests, docs/changelog/version `0.11.0`.

## Fixed in v0.11.3 — response leak detector false positives

- [x] Tightened stack-trace/DB leak rules so ordinary JS/HTML strings such as
  Gitea `copy_error: "Copy failed"` are not masked; added regression test,
  docs/changelog/version `0.11.3`.

## Fixed in v0.11.2 — ACME CSR CommonName

- [x] Replaced rcgen's default `rcgen self signed cert` CommonName with the
  primary domain (or omitted for >64 chars) so Let's Encrypt order finalization
  no longer fails with `rejectedIdentifier`; unit test added and released.

## Completed in v0.11.1 — Apache-2.0 licensing

- [x] Added official Apache-2.0 `LICENSE`, `NOTICE`, `Cargo.toml` license
  metadata, README license section/badge, SPDX copyright headers across source
  files and scripts, and inclusion of license files in release archives and
  installer documentation copies.
- [x] Dependency license audit (`cargo metadata --locked`, 364 packages, no
  missing license, no mandatory copyleft); CI passed; release `v0.11.1`.

## Completed in v0.13.0 — normalization, compressed request bodies, HTTP/2 upstreams

- [x] Hardened baseline normalization variants (dot/slash resolution, null
  bytes, HTML entities, `%uXXXX`/JS escapes, SQL comments, fullwidth/zero-width
  confusables).
- [x] Compressed request body WAF inspection (`gzip`/`x-gzip`, `br`, `deflate`)
  with bounded decoding and fail-closed malformed streams.
- [x] Optional strict HTTP/2 upstreams (gRPC/h2c) per host/path with Admin UI +
  routing status; WebSocket upgrade pass-through verified end-to-end.

## Completed in v0.13.0 — honeypot traps, CRS importer, rule transforms

- [x] Honeypot trap paths with `honeypot_trap` routing and optional in-memory
  auto-blacklist (`honeypot_ban`, TTL configurable, allowlist precedence).
- [x] Rule transformation pipeline and paranoia levels (1–4 global + per-domain).
- [x] Bounded OWASP CRS `SecRule` importer (`POST /api/crs/import`) with explicit
  skipped-construct diagnostics and Settings UI import panel.

## Completed in v0.13.0 — weighted load balancing

- [x] Added smooth weighted round-robin with primary/path/extra upstream weights
  (1–1000), LB page weight editing and `host:port@weight` syntax, routing status
  weights, validation, unit tests and E2E.

## Completed in v0.12.6 — optional syslog forwarding

- [x] Added optional `settings.syslog` (UDP/TCP/TLS, RFC5424/JSON, facility,
  app name, app/request log toggles, TLS insecure option), async worker with
  tracing tee and request-log hook, Admin UI TR/DE, unit tests and live E2E.

## Completed in v0.12.6 — dedicated traffic pages + connection pool settings

- [x] Split admin UI into dedicated Load Balancing, Health Checks, Connection
  Pooling and Rate Limiting pages; added `GET /api/routing/status` and
  persisted `connection_pool` tuning (idle timeout + TCP keepalive) applied to
  Pingora upstream peers; tests and E2E.

## Completed in v0.12.6 — ICAP client and server (initial REQMOD/RESPMOD)

- [x] Added `settings.icap.client` REQMOD/RESPMOD client integration (allow,
  block response, request header/method/target modification, response body
  replacement, fail-open/closed, body limits), built-in ICAP server via
  `config.json` `icap.listen` (OPTIONS/REQMOD WAF/RESPMOD leak masking), Admin
  Settings UI TR/DE, unit tests and live E2E. Initial limitations documented.

## Completed in v0.12.5 — remote IP threat feeds

- [x] Added periodic `ip_feeds` (Spamhaus DROP + plain), conditional fetch and
  last-good cache, allowlist precedence, `ip_feed` block reason, admin API/UI,
  optimized sorted-range `IpSet`, unit tests and live E2E.

## Completed in v0.12.4 — insecure_skip_verify upstream TLS option

- [x] Added `upstream_tls.insecure_skip_verify` host/path-route option with
  admin UI checkboxes and warning, proxy/health-probe integration, tests and
  live E2E; docs/changelog/version `0.12.4`.

## Deferred / known limitations

- **Empty-body 5xx responses:** Pingora finalizes bodyless upstream responses
  before `response_body_filter`; they stay as sanitized empty `5xx` responses.
- **Body leak enforcement:** Pingora streams response headers before body
  chunks, so a body leak cannot be turned into `500`; only `mask` and `monitor`
  modes exist (custom and toggleable leak patterns are supported).
- **Compressed responses:** leak inspection decodes the body and optional
  on-the-fly `gzip`/`br` compression re-encodes outgoing responses. Bodies
  beyond `max_inspect_bytes` are inspected up to the limit and passed through
  unchanged afterwards.
- **Connection draining:** replaced route pools swap atomically, but draining
  in-flight upstream connections on config reload is not implemented.
- **Default CSP:** `Content-Security-Policy` is opt-in because inline upstream
  scripts may break under a default policy.
- **TCP/UDP stream proxying:** proxy scope is HTTP/HTTPS only.
- **Dashboard statistics:** deeper historical dashboards beyond the current
  log analytics/alert summaries and periodic rate-limiter eviction are pending.
- **Windows managed restart:** the Windows Scheduled Task does not automatically
  restart after admin UI self-update (`install.ps1` also needs a real Windows
  runtime test).
- **Live Let's Encrypt issuance:** real public-domain HTTP-01/DNS-01 issuance
  needs an end-to-end test against a public DNS zone and ACME server.
