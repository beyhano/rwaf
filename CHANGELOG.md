# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/) on released tags.

## [0.14.8] - 2027-01-02

### Added

- **Server-side honeypot activity pagination & summary (`src/honeypot.rs`,
  `src/admin.rs`):** added `HoneypotEventsSummary`, `HoneypotEventsPage`, and
  `HoneypotController::events_page(limit, offset, search)` computing
  `total_matched`, `unique_ips`, `credential_attempts`, and `post_payloads`
  across all matching events in a single reverse pass. Updated
  `GET /api/honeypot/events` with `offset` (default `limit` changed from `100`
  to `20`) and returned `total_matched`, `offset`, `limit`, `has_more`, and
  `summary`. Added unit and endpoint tests (329 tests passing).
- **Admin UI pagination controls (`admin-ui/app.js`, `admin-ui/styles.css`,
  `admin-ui/i18n.js`):** added `15 / 25 / 50 / 100` rows-per-page selector,
  `Previous` / compact numbered page buttons with ellipsis / `Next` pager bar,
  range summary (`Showing {start}–{end} of {total}`), empty-search state,
  out-of-range page clamp retry, stale-response guard (`hpReqSeq`), and
  summary-backed stat cards with zero inline styles. Added TR/DE translations
  for 7 new strings.
- **Release housekeeping:** version bumped to `0.14.8` across `Cargo.toml`,
  `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.14.7] - 2027-01-01

### Fixed

- **60-minute traffic chart blocked by strict CSP (`admin-ui/app.js`,
  `admin-ui/styles.css`):** replaced inline `style="height:...%"` bar elements
  (blocked under `Content-Security-Policy: style-src 'self'`) with pure
  inline SVG `<rect>` bars featuring horizontal gridlines, per-minute hover
  tooltips, a `max <peak>/min` axis scale label, and matching legend colors.
  Strict CSP remains unchanged.
- **Remaining inline style removed (`admin-ui/app.js`):** replaced
  `chip.style.marginTop = "4px"` on the Logs bot badge with `.log-bot-chip`
  (zero inline styles left in `admin-ui/app.js` and `admin-ui/index.html`).
- **Release housekeeping:** version bumped to `0.14.7` across `Cargo.toml`,
  `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.14.6] - 2027-01-01

### Fixed

- **Stacked panel-header action buttons (`admin-ui/styles.css`):** scoped
  `.panel-head > div` to `:not(.row-actions)` so header button groups
  (`Refresh`, `Reset stats`, `Purge cache`) stay horizontal across Observed
  Bots, Honeypot Activity, and Cache Statistics panels; added `flex-wrap: wrap`
  on `.panel-head > .row-actions`.
- **Overlapping table action cells (`admin-ui/app.js`):** stopped placing
  `row-actions` / `log-row-actions` (`display: flex`) directly on `<td>`
  elements; wrapped action buttons inside `<td class="col-actions"><div class="row-actions">...</div></td>`
  across Observed Bots, Logs, Access Lists, and Admin Users tables, added
  `col-actions` to `Access Lists` and `Admin Users` `<th>` headers, and added
  `.nowrap` to the Observed Bots `Last seen` cell.
- **Release housekeeping:** version bumped to `0.14.6` across `Cargo.toml`,
  `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.14.5] - 2027-01-01

### Added

- **Pure-Rust bot classification & telemetry (`src/bots.rs`):** added ~100
  case-insensitive `AhoCorasick` (`LeftmostLongest`) signatures across 8
  categories (`ai_crawler`, `search_engine`, `social_preview`, `seo_crawler`,
  `monitoring`, `security_scanner`, `automation`, `empty_ua`) plus custom
  override rules evaluated first, live `ArcSwap` reload, and bounded telemetry
  (`MAX_TRACKED_BOTS = 256` with lowest-count eviction).
- **Persistable bot policy & proxy enforcement (`src/state.rs`,
  `src/runtime.rs`, `src/proxy.rs`):** added `BotCategory`, `BotAction`,
  `BotRuleConfig`, `BotSettings` (default: `enabled: true`, all categories
  `allow` for zero-break visibility), `WafSettings.bots` (`#[serde(default)]`),
  and validation. Enforces `allow`, `monitor`, `challenge`, `honeypot`
  (forwarding `X-Rwaf-Honeypot-Reason: bot_honeypot`), and `block` (403).
- **Logs, CSV, Analytics & Prometheus metrics (`src/logs.rs`,
  `src/metrics.rs`):** added `bot_category` and `bot_name` to `LogEntry` and
  CSV export, `LogQuery.bot_category` filtering and search matching,
  `LogAnalytics` `by_bot_category`/`top_bots`, and Prometheus metrics
  `rwaf_bot_requests_total` and `rwaf_bot_requests_by_category_total`.
- **Bot Management API & Admin UI (`src/admin.rs`, `admin-ui/`):** added
  `GET /api/bots/stats` (`Viewer+`), `DELETE /api/bots/stats` (`Operator+`,
  CSRF, audit `bots.stats.clear`), `POST /api/bots/test` (`Viewer+`, CSRF),
  and `/api/logs?bot_category=...`. Added the **Bot Management** page (`#bots`)
  with live stats, searchable Observed Bots table (`Logs` quick-jump and
  `+ Rule` prefill), 8-category policy matrix with 3 presets, custom rules
  editor, User-Agent classifier tester, Logs `bot_category` filter + inline bot
  badges, and 30 EN/TR/DE translations.

### Changed

- **Release housekeeping:** version bumped to `0.14.5` across `Cargo.toml`,
  `Cargo.lock`, `README.md` (`327 tests`), `install.sh`, `roadmap.md`, and
  synced `src/bots.rs` into `AGENTS.md`.

## [0.14.2] - 2027-01-01

### Added

- **Built-in honeypot activity capture (`src/honeypot.rs`):** added a bounded
  500-event in-memory FIFO log (`HoneypotEvent`, `CapturedCredentials`) and
  `captured_events` count on `HoneypotServerStatus`. `POST` submissions now
  return `DECOY_LOGIN_FAILED_HTML` (*"Invalid username or password."*, HTTP
  `200 OK`, `"Internal Portal"`). Extracts form-urlencoded and JSON
  credentials, interesting headers, `request_id`, trigger reason, bounded
  payload previews (16 KiB read cap / 2 KiB sanitized preview), and direct
  peer IP via `ConnectInfo<SocketAddr>`.
- **Trigger reason forwarding (`src/proxy.rs`):** forwarded
  `X-Rwaf-Honeypot-Reason` on honeypot-routed requests and stripped both
  `x-rwaf-honeypot` and `x-rwaf-honeypot-reason` on real backend requests.
- **Honeypot events admin API (`src/admin.rs`):** added
  `GET /api/honeypot/events?limit=...&search=...` (`Viewer+`) and
  `DELETE /api/honeypot/events` (`Operator+`, CSRF-protected, audit entry
  `honeypot.events.clear`).
- **Live Honeypot Activity UI & inspector modal (`admin-ui/`):** added a
  searchable activity table, live summary counters, 5-second auto-refresh,
  clear button (hidden for `viewer`), and **Inspect** modal (metadata grid,
  highlighted captured credentials box, headers table, payload preview, Copy
  IP, Open in Logs). All attacker-controlled values are rendered strictly via
  raw `.textContent` (no `innerHTML`, no `t()`). Added 31 new EN/TR/DE
  translations in `admin-ui/i18n.js`.

### Changed

- **Release housekeeping:** version bumped to `0.14.2` across `Cargo.toml`,
  `Cargo.lock`, `README.md` (`323 tests`), `install.sh`, and `roadmap.md`.

## [0.14.1] - 2027-01-01

### Added

- **Collapsible grouped sidebar and mobile drawer:** replaced the horizontal
  top navigation with 4 grouped sections (`Overview`, `Traffic & Routing`,
  `Edge Security`, `Configuration`), inline 16×16 SVG icons, persisted desktop
  collapse state (`localStorage`), off-canvas mobile drawer, live
  host/certificate count badges, and an engine status/version footer pill
  (`admin-ui/index.html`, `admin-ui/styles.css`, `admin-ui/app.js`).
- **Slim topbar and `Ctrl+K` / `⌘K` Quick Jump command palette:** added a
  breadcrumb header, user/role badge chip, and keyboard-navigable command
  palette filtering across active-language labels to jump directly to any view
  or Settings panel.
- **Tabbed Settings with sticky dirty-aware Save bar:** split Settings into 6
  hash-routed tabs (`#settings/waf`, `#settings/protection`, `#settings/http`,
  `#settings/tls`, `#settings/integrations`, `#settings/system`), moved IP
  access lists into `Access & Protection`, added a sticky Save bar showing
  unsaved changes, and automatically switched tabs when validation fails on a
  hidden field.
- **Interactive Dashboard and Cache cards:** turned Dashboard stat cards into
  clickable shortcuts and rendered Cache statistics as a mini stat grid.
- **Translations:** added 62 new EN/TR/DE strings in `admin-ui/i18n.js`.

### Fixed

- **Access Lists modal helper:** hoisted `splitLines` to top-level scope and
  removed duplicate local definitions so creating/editing access lists never
  hits a `ReferenceError` (`admin-ui/app.js`).
- **Toast tone mapping:** normalized `toast(..., "success")` to `"ok"` so
  success toasts display the proper green accent.
- **Modal API consistency:** updated `openModal` to accept `content` as an
  alias for `bodyNode`, added a header `×` close button, and auto-built
  Cancel/Confirm footer actions when `onConfirm` is provided.
- **RBAC role badges and visual polish:** fixed Admin Users role badge tones
  (`admin`: `ok`, `operator`: `info`, `viewer`: `neutral`), converted
  `cacheSection` from `<fieldset>/<legend>` to `<section>/<h3>`, and rendered
  an `.empty-state` block when no access lists exist.
- **Release housekeeping:** version bumped to `0.14.1` across `Cargo.toml`,
  `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.14.0] - 2027-01-01

### Added

- **HTTP response cache (`src/cache.rs`):** bounded pure-Rust in-memory
  `GET`/`HEAD` cache with `Cache-Control` (`s-maxage`/`max-age`/`private`/
  `no-store`/`no-cache`), `Set-Cookie`/`Vary: *`/cookie/authorization bypass,
  per-host `cache_enabled`/`cache_ttl_secs` overrides, expiry and oldest-entry
  eviction, `X-Rwaf-Cache` and `Age` headers, Prometheus metrics in
  `src/metrics.rs`, and admin UI/API controls (`GET /api/cache/stats`,
  `POST /api/cache/purge`, EN/TR/DE).
- **Reusable host and path access lists (`src/access_list.rs`):** ordered
  IP/CIDR `allow`/`deny` rules, Argon2 HTTP Basic Auth with a strict pure-Rust
  RFC 4648 base64 decoder, `satisfy_any`, `pass_auth_header` stripping in
  `upstream_request_filter`, `403 access_list_ip` / `401 access_list_auth`
  responses, `/api/access-lists` CRUD with hash redaction, blank-password
  preservation, and `409 Conflict` delete protection when referenced, plus
  host/path assignment UI (EN/TR/DE).
- **Multi-user admin RBAC:** persisted `AppState.admin_users` with `AdminRole`
  (`Viewer` < `Operator` < `Admin`), role-scoped sessions and endpoint
  enforcement, `/api/users` CRUD with last-Admin/primary/self guards and
  session revocation, header role badge, and Admin Users settings UI (EN/TR/DE).
- **DNS-01 ACME wildcard automation (`src/acme.rs`):** single-label wildcard
  domain support under DNS-01, pure-Rust Cloudflare (auto zone lookup, TXT
  create/delete) and Webhook providers with guaranteed DNS cleanup, redacted
  `api_token` handling in `/api/acme/settings` and backup/restore, auto-`Dns01`
  selection for wildcards, and ACME DNS-01 UI controls (EN/TR/DE).
- **Frontend modularization:** extracted the `I18N` dictionary from
  `admin-ui/app.js` into `admin-ui/i18n.js`, loaded before `/app.js` in
  `admin-ui/index.html`, embedded in `src/admin.rs`, and syntax-checked in CI.

### Fixed

- **Honeypot hardening:** normalized `honeypot_trap_matches` (including NUL-byte
  stripping so encoded `/.env%00` traps are caught even when WAF is off),
  stripped spoofed client `X-Rwaf-Honeypot` headers when not routing to the
  honeypot backend, and fixed listener rebind races while skipping identical
  config reloads (`src/proxy.rs`, `src/honeypot.rs`).
- **Alerting accuracy:** `AlertManager::observe` now records `seen_ips` only
  after the `new_attacker_ip` cooldown elapses (`src/alerts.rs`).
- **Log store and analytics integrity:** added a generation counter and shared
  `db_write_lock` in `LogStore::clear` / `LogWriter` so queued pre-clear
  entries are dropped, and replaced key freezing in `AnalyticsState::increment_capped`
  with low-count eviction (`src/logs.rs`).
- **Built-in ICAP server parity:** enforced `body_inspection_limit_bytes`,
  compressed `REQMOD` decoding (`400` on invalid completed stream),
  `inspect_body_structured`, `RESPMOD` `Monitor` mode (`204`),
  `gzip`/`br`/`deflate` decoding with `Content-Encoding` stripping on mask,
  custom response leak rules, and `run_icap_reqmod` continuation past
  `PINGORA_RETRY_BUFFER_LIMIT` preserving `pre_read_replay` (`src/icap.rs`,
  `src/proxy.rs`).
- **Single WAF compilation:** consolidated rule compilation into
  `CompiledRuleSet` / `compile_ruleset` / `swap_ruleset` so `Runtime::apply_locked`
  compiles rules once (`src/waf.rs`, `src/runtime.rs`).
- **Release housekeeping:** version bumped to `0.14.0` across `Cargo.toml`,
  `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.13.6] - 2027-01-01

### Added

- **Reverse proxy core:** `HostType` (`proxy`, `redirect`, `block_404`),
  `force_https` redirects (`301`/`302`/`307`/`308`) with
  `redirect_preserve_path`, path-route URI rewriting (`strip_prefix`,
  `rewrite_prefix`, `upstream_host_header` with `$upstream`), exact-first
  single-label wildcard matching in `CertStore` and `RouteTable`, pending ACME
  certificate recovery (`acme::recover_pending_certificates`),
  `weighted_round_robin` / `least_connections` / `ip_hash` load balancing,
  passive 5xx circuit breaking, preserved pool state across reloads
  (`RouteTable::try_from_state_preserving`), on-the-fly gzip/brotli response
  compression, custom request/response headers, and CORS preflight handling
  with EN/TR/DE admin UI controls.
- **Enterprise WAF depth:** new `src/fingerprint.rs` module computing JA4H
  fingerprints (logged on `LogEntry::ja4h`) and TLS profiles; expanded
  normalization transforms (`CmdLine`, `Base64Decode`, `HexDecode`,
  `NormalizePathWin`, trailing dot-segments, ES6 `\u{...}` escapes, homoglyph
  folding on comment-stripped variants); chained rules (`ChainCondition`),
  header-name scanning, structured JSON/XML/multipart body inspection (skipping
  binary parts, gated by `inspect_multipart`), and 11 built-in WAF categories
  (`ssrf`, `xxe`, `ssti`, `jndi`, `nosqli`, `protocol`).
- **CRS, rate limiting, challenge, leak rules, and GeoIP:**
  `import_crs_with_data` supporting chained rules (`!@` continuations and
  broken-chain guards), `@pmFromFile`, `SecRuleRemoveById`, and
  `SecRuleUpdateActionById`; scoped per-host/path/method rate limits and
  bounded brute-force auto-bans; pluggable challenge providers (`pow`,
  `turnstile`, `hcaptcha`) with secret redaction; custom and toggleable
  response leak rules; and live-reloadable `DynamicGeoIp` (`POST
  /api/geoip/reload` and `SIGHUP`).
- **Observability, runtime consolidation, and admin operations:** new
  `src/metrics.rs` rendering Prometheus metrics at authenticated `GET /metrics`;
  W3C `traceparent` generation, forwarding, and echoing in `src/proxy.rs`;
  unified shared `control_runtime` (`rwaf-control`) via `web::spawn_on` and
  `admin::spawn_on`; `GET /healthz`, `GET /readyz`, drop counters on
  `GET /api/status`, bounded `AuditLog` (`GET /api/audit`),
  `POST /api/account/password`, redacted `GET /api/backup` and preserving
  `POST /api/restore`, and dry-run `POST /api/waf/test` (encoding raw spaces
  in path/query as `%20`); session TTL (`12h`), cap (`128`), `Secure` cookie
  flag, and admin security headers; admin UI hash routing, dropped-message
  dashboard card, certificate expiry badges, and Operations & Security panels
  (EN/TR/DE).
- **CI and release integrity:** `.github/workflows/ci.yml` adds
  `windows-check` (`windows-latest`, `cargo test --locked`) and
  `security-audit` (`rustsec/audit-check@v2`); `.github/workflows/release.yml`
  generates `SHA256SUMS.txt` and `src/update.rs` enforces checksum
  verification on self-update.

### Fixed

- **Security and correctness hardening:** `upstream_http2` ALPN/h2c wiring,
  ICAP `RESPMOD` and compressed leak inspection fixes, alerting secret
  redaction and `connection_pool` preservation on settings save, multi-value
  `X-Forwarded-For` handling, fail-closed `400` on unsupported
  `Content-Encoding`, bounded decompression limits and UTF-8-safe truncation,
  CRS `!@`/`phase:3`/`phase:4`/`@strmatch` handling, strict single-label
  wildcard `domain_covered`, bounded `temporary_bans`, CSV formula
  neutralization, persistent `SyslogTransport`, parallel `JoinSet` health
  checks, 4 MiB body limit on `/api/crs/import`, and Windows scheduled task
  settings in `install.ps1`.
- Version bumped to `0.13.6` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, `roadmap.md`, and `AGENTS.md`.

## [0.13.5] - 2026-12-31

### Added

- **Built-in honeypot decoy server and dedicated Honeypot admin page:** new
  persisted `honeypot.embedded_server` (`enabled`, `listen`, default
  `127.0.0.1:9999`) and `honeypot.use_embedded` allow routing suspicious or
  WAF-blocked traffic to an embedded static decoy listener managed inside the
  rwaf process. The server starts, stops, and rebinds live through a background
  watch task (`Runtime::apply`), serves only a static decoy login page, tracks
  hits and last-hit timestamps, and reports running/error status through
  `GET /api/honeypot/status`. New **Honeypot** nav page moves routing/trap
  path/auto-blacklist controls out of Settings and adds target selection,
  live built-in server start/stop controls, bind address, status panel, and
  TR/DE translations. External decoy targets remain unchanged. Validation
  rejects invalid listen addresses and built-in targets selected while the
  embedded server is disabled.

- Version bumped to `0.13.5` across `Cargo.toml`, `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.13.0] - 2026-12-31

### Added

- **Honeypot trap paths and auto-blacklist:** `HoneypotSettings.trap_paths`
  (default `/.env`, `/wp-login.php`, `/.git/config`, `/xmlrpc.php`) silently
  route matching requests to the decoy upstream with reason `honeypot_trap`.
  Optional `auto_blacklist` adds the client IP to an in-memory runtime ban
  (`blacklist_ttl_secs`, default 3600, `null` = until restart; max 30 days);
  banned clients receive `403` reason `honeypot_ban` and allowlisted IPs stay
  exempt. Admin Settings gains trap path, auto-blacklist, and TTL controls.
- **Normalization hardening:** baseline scan variants now also cover path dot
  resolution and slash collapsing (`//`, `/./`, `/../`), null-byte removal, HTML
  entity decoding, IIS-style `%uXXXX` decoding, JS escape decoding, comment
  obfuscation variants (`/**/`), fullwidth/zero-width/homoglyph folding, and
  whitespace collapsing, while retaining the original decoded field scan.
- **Compressed request body inspection:** request bodies with
  `Content-Encoding: gzip`/`x-gzip`, `br`, or `deflate` are decompressed
  (bounded by the body inspection limit) before WAF rule and CRS rule scanning;
  truncated captures are decoded best-effort, while completed malformed
  streams fail closed with `400` reason `invalid_content_encoding`. The original
  compressed body is still forwarded unmodified.
- **Upstream HTTP/2 (gRPC/h2c) and WebSocket pass-through:** per-host and
  per-path `upstream_http2` enables strict HTTP/2 (ALPN `h2` over TLS; h2c prior
  knowledge for cleartext gRPC upstreams) with Settings/host/path/Load Balancing
  UI controls and routing-status reporting. HTTP/1.1 WebSocket upgrades pass
  through the proxy (verified end-to-end). Default remains HTTP/1.1.
- **OWASP CRS subset importer and transformation pipeline:** `POST
  /api/crs/import` parses single (non-chained) ModSecurity/CRS `SecRule`
  directives with common variables/operators, CRS transforms, severity-based
  anomaly scores, `paranoia-level` metadata, and `crs_id`; unsupported
  constructs (chains, `@detectSQLi`/`@detectXSS`, unknown variables/transforms,
  actions such as `ctl`/`skip`) are reported in `skipped` diagnostics. Rules
  support per-rule transformation pipelines (`lowercase`, `url_decode`,
  `url_decode_uni`, `html_entity_decode`, `remove_nulls`, `replace_nulls`,
  `compress_whitespace`, `remove_whitespace`, `trim`, `normalize_path`,
  `remove_comments`, `replace_comments`, `remove_comments_char`, `js_decode`).
  New `paranoia_level` setting (1–4, default 1) and per-host policy override
  filter imported/custom rules; Settings UI gets paranoia controls, per-rule PL
  and transforms columns, and a CRS import panel with skipped-line reporting.
- **Weighted load balancing:** smooth weighted round-robin for default and
  path-route upstream pools. `ProxyHost.upstream_weight` and
  `PathRoute.upstream_weight` (1–1000, default 1) weight the primary endpoint;
  `UpstreamTarget.weight` weights each extra upstream. Load Balancing page edits
  the primary weight and accepts `host:port@weight` lines, shows `×weight` on
  endpoint badges, and routing status includes endpoint weights. State
  validation, unit tests for weighted distribution/health fallback, and E2E
  coverage added.

- Version bumped to `0.13.0` across `Cargo.toml`, `Cargo.lock`, `README.md`, `install.sh`, and `roadmap.md`.

## [0.12.6] - 2026-12-31

### Added

- **Optional built-in syslog forwarding:** new persisted `settings.syslog`
  (disabled by default) with host, port, protocol (`udp`, `tcp`, `tls`),
  format (`rfc5424` with JSON message or raw `json` line), facility, app name,
  application/request log toggles and TLS `insecure_skip_verify`. Existing
  stdout/file logs, Admin Logs, `logs.redb`, exports, and alerts are unchanged;
  syslog is an additional asynchronous bounded worker. Live settings changes
  apply without restart; syslog failures never block requests. Admin Settings
  UI section with TR/DE localization added.
- Unit tests for syslog formatting, UTC timestamp formatting, UDP/TCP delivery,
  worker forwarding, and state validation; live E2E coverage for UDP/TCP/TLS,
  live protocol/format switches, request-log toggle, disable, and existing log
  store preservation.

- **ICAP client (REQMOD/RESPMOD, initial general support):** new persisted
  `settings.icap.client` (disabled by default) with host/port, REQMOD/RESPMOD
  service paths, per-direction toggles, timeout, max body bytes, and
  fail-open/fail-closed policy. Proxy REQMOD buffers request body/headers,
  supports `204` allow, request header/method/target modifications, and
  encapsulated HTTP block responses; RESPMOD buffers response bodies and
  applies replacement bodies from `200` responses while preserving existing
  response leak inspection. Initial limitations: request body replacement and
  ICAP-modified response status/headers are not applied yet; RESPMOD currently
  uses a synchronous exchange in the response body filter.
- **Built-in ICAP server:** optional `config.json` `icap.listen` starts an
  ICAP listener handling `OPTIONS` (`Methods: REQMOD, RESPMOD`), `REQMOD`
  (WAF inspection returning `204` or an encapsulated `403` block response), and
  `RESPMOD` (response leak masking returning the modified response or `204`).
- **Admin API/UI:** Settings → ICAP client section with validation and TR/DE
  localization; server listener documented via bootstrap config.
- Unit tests for protocol round-trips, 204 parsing, server REQMOD block/allow,
  server RESPMOD masking, and state validation; E2E coverage for both built-in
  server and client (modification, body replay, block response, response body
  replacement, fail-open/closed, disable).

- **Dedicated admin pages for traffic features:** split the growing Settings /
  host modal UI into separate pages — **Load Balancing**, **Health Checks**,
  **Connection Pooling**, and **Rate Limiting** — with their own nav entries.
  Load Balancing/Health Checks read live upstream state from the new
  `GET /api/routing/status` endpoint and edit default pool upstreams/timeouts
  or health probes per host; Settings and the host modal no longer show the
  moved fields. All existing fields remain in the host update API/persistence.
- **Connection pool settings:** persisted `settings.connection_pool`
  (`idle_timeout_secs`, `tcp_keepalive_idle_secs`,
  `tcp_keepalive_interval_secs`, `tcp_keepalive_count`) applied globally to
  Pingora `HttpPeer` upstream options (connection pooling/reuse stays built in);
  validated and exposed in the new Connection Pooling page.
- **Rate Limiting page:** per-client-IP and per-path/URI rate limit form moved
  out of Settings into its own page while preserving the same `rate_limit`
  settings contract.
- **Routing status API:** `GET /api/routing/status` returns enabled host pools,
  endpoints with live healthy flags, timeouts, path-route pools and health
  check configuration.
- Unit validation test for connection pool settings and E2E coverage for
  routing status, connection pool settings, rate-limit settings and dedicated
  host update payloads.

- Version bumped to `0.12.6` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.12.5] - 2026-12-31

### Added

- **Remote IP threat feeds:** `settings.ip_feeds` admin configuration for
  Spamhaus DROP-style (`CIDR ; SBL...`) and plain IP/CIDR lists with per-feed
  name, URL, format, enabled flag and refresh interval (1–168 hours). Background
  refresh loop uses conditional `ETag`/`Last-Modified` requests, keeps the last
  good cached list on fetch/parse errors, stores cache/status in state (never in
  manual `blacklist_ips`), and applies updated lists atomically via
  `DynamicGuard`. Allowlist always overrides feed entries; feed blocks log
  `reason: "ip_feed"` with a dedicated block page message.
- **Admin API/UI:** `GET /api/ip-feeds/status`, `POST /api/ip-feeds/refresh`
  (all due feeds or one id), Settings → IP feeds editor with status counts/times/
  errors, manual refresh action, and TR/DE localization.
- **Faster IP matching:** `IpSet` now uses sorted merged range sets with
  O(log n) binary-search lookup for both exact addresses and CIDR ranges,
  keeping thousands of feed entries cheap per request.
- Unit tests for feed parsing/conditional fetch/due logic, state validation and
  cache pruning, guard precedence/config matching, large range sets, plus live
  E2E coverage for refresh, 304, failure preservation, allowlist override,
  disable/remove and plain format.
- Version bumped to `0.12.5` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.12.4] - 2026-12-31

### Changed

- **Log traffic chart palette:** total bars use a light orange gradient and the
  blocked overlay uses a deep/dark red gradient, with matching legend markers.
- Version bumped to `0.12.4` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.12.3] - 2026-12-31

### Changed

- **Log traffic chart palette:** total traffic bars now use the theme's amber
  (`--accent`) gradient instead of cyan/blue, with matching legend marker,
  subtle amber chart tint and hover highlight; blocked traffic stays red for
  contrast.
- Version bumped to `0.12.3` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.12.2] - 2026-12-31

### Changed

- **Log traffic chart colors:** total bars now use a cyan/blue gradient and
  blocked overlay uses a red gradient instead of plain gray, with a subtle
  chart background tint, hover highlight and a `Total` / `Blocked` legend
  (localized in TR/DE).
- Version bumped to `0.12.2` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.12.1] - 2026-12-31

### Fixed

- **Log analytics overflow layout:** long paths/rules/IPs in the dashboard
  analytics cards no longer spill over neighboring columns. Analytics cards
  and list rows now shrink within their grid tracks, names truncate with an
  ellipsis and expose the full value via tooltip, and counts stay aligned.
- Version bumped to `0.12.1` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.12.0] - 2026-12-31

### Added

- **Upstream TLS `insecure_skip_verify` option:** per-host and per-path-route
  `upstream_tls.insecure_skip_verify` (default `false`) disables backend
  certificate chain and hostname verification (equivalent to Caddy's
  `tls_insecure_skip_verify`) for HTTPS upstreams; also applies to HTTPS
  health probes. Listed in proxy host/path-route views, editable from the
  host and path-route TLS editors with an explicit insecure warning, and
  persisted live. Added unit and live E2E tests covering skip-verify success,
  default 502 on self-signed backend without CA, and custom CA+SNI success.
- Version bumped to `0.12.0` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.11.3] - 2026-12-31

### Fixed

- **Response leak detector corrupted ordinary HTML/JS:** the stack-trace rule
  matched case-insensitive `*Error:`/`*Exception:` text anywhere, so Gitea's
  inline `window.config` line `copy_error: "Copy failed"` was masked into
  `*********** ***** ********`, breaking `JSON.parse`/frontend with
  "Gitea JavaScript code couldn't run correctly". The detector now requires
  real stack-trace signals (Python traceback/file frames, Java/JS `at` frames
  with file:line[:col], Go goroutine headers, or uppercase exception class
  names followed by `: message`), and the database vendor error rule no longer
  bridges arbitrary text. Added regression tests with Gitea i18n HTML and real
  stack-trace samples.
- Version bumped to `0.11.3` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.11.2] - 2026-12-31

### Fixed

- **ACME order finalization rejected CSR:** rcgen's default distinguished name
  carries the CommonName `"rcgen self signed cert"`, which Let's Encrypt rejects
  as an invalid domain identifier during `finalize` (`rejectedIdentifier`:
  Domain name contains an invalid character). CSR generation now replaces the
  default DN with the primary requested domain as CommonName when it fits the
  64-character CN limit (omitting CN otherwise) while keeping all requested
  domains in the DNS SAN extension.
- Added unit test asserting the CSR CommonName is the primary domain and never
  contains rcgen's default string.
- Version bumped to `0.11.2` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.11.1] - 2026-12-30

### Changed

- **Apache-2.0 licensing:** added official `LICENSE` file and `NOTICE`
  (`Copyright 2026 Beyhan Oğur`), `license = "Apache-2.0"` in `Cargo.toml`,
  README license badge and License section, SPDX copyright headers in source
  files/scripts, and included `LICENSE`/`NOTICE` in release archives and
  installer documentation copies.
- Version bumped to `0.11.1` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.11.0] - 2026-12-30

### Added

- **Admin-managed ACME settings:** ACME account email and optional directory URL
  now live in persisted `AppState.acme` and are edited in **Settings → Let's
  Encrypt / ACME** instead of `config.json`. `GET /api/acme/settings` and
  `PUT /api/acme/settings` (auth + CSRF) validate email/directory URL, persist
  live, and allow disabling ACME by clearing the email.
- **Live ACME configuration:** `Runtime::acme_config()` reads the current
  persisted state for issuance and renewal (no restart needed after changing
  Settings). Legacy `config.json` `acme` block is imported into state once when
  state has no ACME block; an explicit disable in Settings is not resurrected
  by the legacy config on restart.
- **Settings UI:** Let's Encrypt / ACME section with email, directory URL
  (default Let's Encrypt production / staging hint), validation, and
  EN/TR/DE translations; host ACME hint now points to Settings.
- Unit tests for ACME settings validation/API/disable, legacy config migration
  and `Runtime::acme_config`; jsdom UI coverage for ACME settings; live E2E
  suite covering admin ACME configuration, persistence, validation, disable,
  and legacy config migration/disable persistence across restart.

### Changed

- `config.example.json` no longer contains an ACME email and enables the
  `0.0.0.0:443` HTTPS listener; installer prompt points ACME setup to the admin
  panel.
- Version bumped to `0.11.0` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.10.0] - 2026-12-30

### Added

- **Log analytics:** `LogStore` tracks incremental aggregates (action counts,
  reason breakdown, top blocked IPs, top triggered rules, top blocked
  paths/hosts, 60 one-minute total/blocked buckets), restored from `logs.redb`
  on startup and reset by **Clear logs**. `GET /api/logs` now includes an
  `analytics` object and supports a `status` filter in addition to
  `action`/`reason`/`ip`/`host`/`search`/`before_id`.
- **Log export and UI filters:** `GET /api/logs/export?format=csv|json` exports
  up to 10,000 filtered entries as an attachment (CSV with escaping).
  Admin Logs screen adds IP/host/reason/status filters, a 60-minute traffic
  chart, top attacker IP/rules/paths/reason panels, CSV/JSON export links, and
  row quick actions (Block IP, Allow IP, Exclude path).
- **Alerting (`settings.alerting`):** webhook and Telegram notification
  channels with block-burst thresholds (`window_secs`, `block_threshold`),
  watched log reasons (`watch_reasons`), first-seen attacker IP alerts
  (`alert_new_ip`), cooldown, async delivery off the request path, bounded
  alert history (`GET /api/alerts/history`), and test endpoint
  (`POST /api/alerts/test`). Webhook payloads include event/details and an
  `X-Rwaf-Event` header; delivery failures are recorded without exposing URLs
  or tokens.
- **Settings → Alerting:** enable/disable alerting, webhook URL, Telegram bot
  token/chat ID, window/threshold/cooldown, watched reasons, new-IP alert,
  test-alert button, and recent alert history; EN/TR/DE translations.
- **Dashboard:** total/blocked/monitored request cards and a Recent attacks
  panel with the latest blocked requests.
- Unit tests for alerting settings validation/triggers, log analytics/status
  filter/CSV export, admin settings roundtrip; expanded jsdom UI tests and a
  live E2E suite covering analytics, filters, exports, webhook alert delivery,
  new-IP alerts, alert history/test, and failed-webhook reporting.

### Changed

- Added `src/alerts.rs` (`AlertManager`) wired into `Runtime`, `RwafProxy`,
  and admin API; `Runtime::apply` updates alert settings live without resetting
  cooldowns when unchanged.
- Version bumped to `0.10.0` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  `install.sh`, and `roadmap.md`.

## [0.9.0] - 2026-12-30

### Added

- **Custom proxy error pages (`fail_to_proxy`):** upstream connect failures,
  timeouts and internal proxy errors now return rwaf's own content-negotiated
  HTML/JSON error page (`build_upstream_error_response`) with status preserved,
  `X-Request-Id`, `Cache-Control: no-store`, configured security headers, and
  HEAD handling instead of Pingora's generic error page. Logged as
  `reason: "upstream_error"`.
- **Compressed response body inspection:** `response_body_filter` now
  stream-decodes `gzip`/`x-gzip`, `br` and `deflate` encoded response bodies
  (`flate2`, `brotli`) before leak inspection, masks matched leaks in decoded
  bytes, removes `Content-Encoding` and stale `Content-Length`, and delivers
  decoded bytes to the client. Unknown or stacked encodings are skipped without
  modifying the response.
- **HTTP health checks:** per-host optional `health_check_http` config
  (`path` default `/healthz`, optional `expected_status` default `200-399`,
  optional `host` header). Health probes send HTTP `GET` over HTTP or HTTPS
  (`rustls` with verified webpki roots, custom CA, and mTLS client cert/key via
  `tokio-rustls`); hosts without the config keep the TCP connect probe.
  UI host form and EN/TR/DE translations updated.
- **File-based live reload:** background watcher polls `storage.path` every 2
  seconds and reloads persisted state through `Runtime::reload_from_store()`
  (validate, rebuild, swap via `ArcSwap`, no restart, no re-persist), skipping
  no-op reloads for admin-originated writes. Unix `SIGHUP` triggers an immediate
  reload. Invalid files are rejected with a warning and live state is kept.
- Unit tests for response decoders (gzip/brotli/deflate), HTTP health status
  parsing, `HttpHealthCheckConfig` validation/defaults, admin host roundtrip,
  `Runtime::reload_from_store()` including invalid-file handling, plus live E2E
  coverage for proxy error pages, gzip/br/deflate leak masking, HTTP/HTTPS
  health checks, state-file reload, SIGHUP and invalid-file resilience.

### Changed

- Added direct dependencies `brotli 3.5.0`, `tokio-rustls` (ring/tls12/logging)
  and `webpki-roots`.
- `roadmap.md` added with completed, current and deferred items.
- Version bumped to `0.9.0` across `Cargo.toml`, `Cargo.lock`, `README.md`, and
  `install.sh`.

## [0.8.0] - 2026-12-30

### Added

- **Response body leak protection (`response_body_filter`):** new persisted
  `WafSettings.response_inspection` (`enabled`, `hide_upstream_errors`,
  `inspect_body_leaks`, `mode: mask|monitor`, `max_inspect_bytes` default
  256 KiB / max 5 MiB, `content_types` default HTML/JSON/text/XML/JS).
  `inspect_response_body_leaks` detects valid Luhn card numbers, API keys/JWTs,
  PEM private keys, stack traces (Python/Java/JS/Go frames) and SQL/DB error
  messages (`resp-leak-*` rule IDs). In `mask` mode matched bytes are replaced
  with `*` in place preserving byte length and `Content-Length`; `monitor` mode
  leaves the body intact. Detections log `reason: "response_leak"`,
  `action: "monitor"` and matched rule IDs. Compressed responses and non-listed
  content types are skipped; inspection buffers up to the configured limit.
- **Upstream 5xx error hiding:** `upstream_response_filter` intercepts upstream
  responses with status ≥ 500 and returns a sanitized rwaf HTML/JSON error page
  (content-negotiated via `Accept`, includes `X-Request-Id`, status preserved)
  instead of raw backend error bodies; strips backend `Server`/`X-Powered-By`
  and body headers (`content-length`, `content-encoding`, `etag`, etc.).
  Logged as `reason: "upstream_5xx"`. Empty-body 5xx responses remain sanitized
  (`500` with no raw body) as Pingora finalizes bodyless upstream responses.
- **Admin UI Settings → Response protection:** enables/disables response
  protection, 5xx hiding and body leak inspection; `mask` vs `monitor` mode,
  max inspected bytes and content-type list; EN/TR/DE translations.
- Response leak unit tests and live response-protection tests; settings test
  covers `response_inspection`.

### Changed

- `WafEngine` snapshots and live `apply_settings` carry
  `ResponseInspectionSettings`; state validation enforces
  `max_inspect_bytes` range and valid content-type tokens.
- Version bumped to `0.8.0` across `Cargo.toml`, `Cargo.lock`, `README.md`, and
  `install.sh`.

## [0.7.0] - 2026-12-30

### Added

- **Path-based upstream routing (`PathRoute`):** per-host URL prefix routes
  (`path_prefix`, `scheme`, `upstream_host`, `upstream_port`, `extra_upstreams`,
  connect/read/write timeouts, optional `upstream_tls`). Longest prefix matching
  on segment boundaries (`/api/v2` wins over `/api`, `/apiv2` stays default);
  prefixes normalized/validated with duplicates rejected. Each path route owns a
  round-robin/failover/health-checked upstream pool.
- **Honeypot routing:** global `honeypot` settings (`enabled`, `scheme`,
  `upstream_host`, `upstream_port`, `score_threshold`, `route_blocked_waf`).
  WAF-blocked requests (or suspicious scores at/above `score_threshold`) are
  silently sent to the decoy backend instead of returning 403, receiving the
  `X-Rwaf-Honeypot` marker; logs record `action: "honeypot"` (`honeypot_requests`
  stat) and the admin UI exposes settings plus dashboard/logs counters.
- **Backend TLS / mTLS / SNI (`UpstreamTlsConfig`):** optional `upstream_tls`
  for host default and path-route pools with SNI override, custom CA bundle
  verification, and mTLS client certificate/key. Validated and compiled before
  persistence; client private keys are redacted from API views
  (`has_client_key`) and preserved across host/path updates when omitted.
- **Outbound request header hygiene (`request_headers` settings):** configurable
  `enabled`, `strip_spoofing_headers`, and custom `strip_headers`. Removes
  proxy trace headers (`proxy`, `via`, `x-original-url`, `x-rewrite-url`,
  `x-forwarded-prefix`, `x-custom-ip-authorization`) and untrusted client-IP
  headers (`forwarded`, `true-client-ip`, `cf-connecting-ip`), then writes
  authoritative `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, and
  `X-Forwarded-Host` (untrusted peers cannot spoof them).
- **UUIDv4 request IDs:** `generate_request_id` (getrandom with fallback)
  replaces the numeric counter. The same UUID appears in the response
  `X-Request-Id`, backend request header, block page/JSON response, structured
  logs, and log search; legacy numeric log `request_id` values still
  deserialize.
- **Admin API & UI (EN/TR/DE):** host modal editors for additional upstreams,
  timeouts, health checks, path routes (including per-path timeouts and TLS/mTLS),
  backend TLS/mTLS/SNI; Settings sections for request header cleanup and
  honeypot routing; host/table indicators and logs honeypot stats.

### Changed

- `upstream_peer` builds `HttpPeer` from the selected path/default pool with
  round-robin/failover endpoint selection, pool timeouts, SNI, CA and mTLS
  client cert/key; `fail_to_connect` retries the next untried upstream.
- `upstream_request_filter` sanitizes spoofed/internal headers before writing
  authoritative forwarding headers and `X-Request-Id`.
- State/API validation and tests cover path routes, upstream TLS/mTLS, honeypot,
  request headers, failover/health checks and request ID propagation.
- Version bumped to `0.7.0` across `Cargo.toml`, `Cargo.lock`, `README.md`, and
  `install.sh`.

## [0.6.0] - 2026-12-30

### Added

- **Auto & Custom List WAF rule modes (`src/state.rs`, `src/waf.rs`):** added
  `RuleMode::{Auto, CustomOnly}` and `disabled_builtin_categories` supporting
  the 5 builtin categories (`sqli`, `xss`, `lfi`, `rce`, `scanner`). Shared
  validation helpers (`validate_builtin_categories`, `validate_body_inspection`,
  `validate_rules`) enforce clean rules and categories before applying.
- **Auto & Custom List body inspection (`src/state.rs`, `src/waf.rs`,
  `src/proxy.rs`):** added `BodyInspectionMode::{Auto, Custom, Off}` and
  `BodyInspectionSettings { mode, content_types, excluded_paths }`, checked via
  `WafEngine::should_inspect_body(path, content_type)` for both pre-upstream
  retry-buffered and streaming body inspection.
- **Per-domain WAF policies (`src/state.rs`, `src/routes.rs`, `src/runtime.rs`,
  `src/proxy.rs`, `src/admin.rs`):** added optional `ProxyHost.waf_policy`
  (`HostWafPolicy`) with `effective_host_settings(global, policy)`. Each host's
  `WafEngine` is compiled once in `RouteTable::try_from_state` so invalid host
  regexes fail before persistence, and selected per request via
  `RwafProxy::active_waf`. Security headers remain global.
- **Admin UI controls & reusable editors (`admin-ui/app.js`,
  `admin-ui/styles.css`):** extracted `createRulesEditor` and
  `createCategoryCheckboxes`, added plain-language EN/TR/DE labels for the 5
  builtin categories, global Auto/Custom rule and body inspection controls, a
  `custom` badge in the host table WAF column, and a **Customize WAF for this
  domain** panel in the host modal.

### Fixed

- Adding a custom rule in the default `Auto` rule mode no longer disables the
  28 builtin WAF rules; builtins remain active (minus disabled categories and
  same-ID overrides) alongside custom rules.

### Changed

- Version bumped to `0.6.0` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  and `install.sh`.

## [0.5.0] - 2026-12-30

### Added

- **GeoIP `.mmdb` country filtering (`src/geoip.rs`):** optional
  `geoip: { db_path }` in `config.json` (pure-Rust `maxminddb 0.35.0`, no
  `mmap`/`unsafe-str-decode`). Supports `blocked_countries`,
  `allowed_countries` (allowlist enforcement), and `challenge_countries`
  (ISO 3166-1 alpha-2). Exposes `geoip_loaded` in `GET /api/status`.
- **Stateless JS Challenge Proof-of-Work (`src/js_challenge.rs`):** pure-Rust
  `sha2 0.11.3` + `hmac 0.13.0` HMAC-SHA256 signed PoW tokens and IP+host-bound
  `rwaf_challenge` cookies. Supports all three triggers: GeoIP country policy,
  WAF score-threshold (`challenge.score_threshold`), and per-host always-challenge
  mode (`challenge_enabled`). Serves a dark-theme HTML challenge page using
  WebCrypto SHA-256 with a compact pure-JS SHA-256 fallback for plain HTTP
  origins (and JSON `reason: "js_challenge"` when negotiated).
- **Non-blocking ring buffer & persistent `logs.redb` (`src/logs.rs`):**
  bounded in-memory `VecDeque` ring buffer (default `2000`) plus separate
  `0600` `logs.redb` (default sibling next to `storage.path`, configurable via
  optional `logs: { path?, max_entries?, ring_capacity? }`). Request logging
  uses non-blocking `mpsc::Sender::try_send` (`dropped_disk_writes` counter)
  and a batched async `writer_loop` (128 items / 250ms coalesce, auto-pruning
  oldest entries above `max_entries`). Pre-warms the ring buffer on restart and
  falls back to `redb` for older historical queries.
- **Admin Logs API & Live Logs UI (EN/TR/DE):** added `GET /api/logs`
  (`limit`, `before_id`, `action`, `ip`, `host`, `reason`, `search`), CSRF
  protected `DELETE /api/logs`, `total_requests`/`blocked_requests` on
  `GET /api/status`, and the **Logs** tab with stat cards, action filter,
  debounced search, 3s auto-refresh, `Load older` pagination, and `Clear logs`
  confirmation. Also added GeoIP and JS Challenge controls to Settings and
  `JS Challenge enabled` to the host modal.

### Changed

- Synced `config.example.json` with `"geoip": null` and `"logs": null`.
- Version bumped to `0.5.0` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  and `install.sh`.

## [0.4.0] - 2026-12-30

### Added

- **Request body size limits:** configurable `max_request_body_bytes` (global
  and per-host override), returning `400` on invalid or conflicting
  `Content-Length` headers and `413` both pre-upstream and while streaming.
- **Content-negotiated block & error pages:** `src/response.rs` serves styled
  HTML or JSON error responses (`Accept`-negotiated) with `X-Request-Id`,
  `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Retry-After: 1` for `429`, and bodyless `HEAD` responses.
- **WAF monitor mode:** `WafMode::{Block, Monitor}` logs detections without
  blocking while keeping IP blacklists, rate limits, and size limits enforced.
- **CIDR IP controls & trusted proxies:** IPv4/IPv6 CIDR support (`ipnet`) for
  `blacklist_ips`, `allowlist_ips` (bypassing blacklist, rate limits, and WAF),
  and `trusted_proxies` (anti-spoofing right-to-left `X-Forwarded-For` /
  `X-Real-IP` resolution).
- **Count-Min Sketch rate limiting:** fixed-memory `pingora-limits` quotas for
  per-IP and optional per-URI (`ip + host + path`) rate limiting.
- **Targeted WAF rules & bounded body inspection:** `RuleTarget` scopes
  (`any`, `path`, `query`, `headers`, `user_agent`, `referer`, `cookie`,
  `body`) with builtin scanner UA rules scoped to `user_agent` to reduce false
  positives, plus pre-upstream inspection of JSON/form/XML/text bodies up to
  `body_inspection_limit_bytes` (default 64 KiB, max 10 MiB) via Pingora retry
  buffering with streaming fallback for larger bodies.
- **Response security header hardening (`response_filter`):** strips `Server`,
  `X-Powered-By`, `X-AspNet-Version`, and `X-AspNetMvc-Version`; injects
  configurable `X-Content-Type-Options: nosniff`, `X-Frame-Options`
  (`SAMEORIGIN`), `Referrer-Policy` (`strict-origin-when-cross-origin`),
  optional `Content-Security-Policy`, HTTPS-only `Strict-Transport-Security`,
  and `X-Request-Id`.
- **Client IP & protocol forwarding (`upstream_request_filter`):** forwards
  `X-Real-IP`, anti-spoofing `X-Forwarded-For`, `X-Forwarded-Proto`,
  `X-Forwarded-Host`, and `X-Request-Id`.
- **Multi-upstream failover, health checks & timeouts:** per-host
  `extra_upstreams` with round-robin selection, passive connect retry via
  `fail_to_connect`, background TCP health checks
  (`routes::health_check_loop`), and per-host connect/read/write timeouts.
- **Admin API & UI controls (EN/TR/DE):** full management for WAF mode, size
  limits, CIDR lists, per-URI rate limits, rule targets, body inspection limit,
  response security headers, and multi-upstream/timeout/health-check settings.

### Changed

- Version bumped to `0.4.0` across `Cargo.toml`, `Cargo.lock`, `README.md`,
  and `install.sh`.

### Fixed

- Removed a stray `bodyInspectInput` reference in `openHostModal`
  (`admin-ui/app.js`) that would have thrown a `ReferenceError` when saving a
  proxy host.

## [0.3.2] - 2026-12-30

### Changed

- Version bump for end-to-end verification of the admin-UI self-update and
  automatic service restart flow. No functional changes.

## [0.3.1] - 2026-12-30

### Fixed

- Dashboard **Software update** card now always renders the **Update** button
  alongside **Check for updates** with a live status badge (`Checking…`,
  `Up to date`, `Update available`, `Check failed`); the button stays disabled
  while checking, when already up to date, or after a check error, and enables
  when a newer release is available.
- Installed certificates table (`certTable`) now appends its `tbody`, fixing
  the permanently empty table body on the SSL Certificates page.
- Fixed language selector (`.lang-select`) sizing, missing dropdown chevron,
  and `<option>` contrast in the masthead and auth screen.
- Fixed table-cell alignment and borders on `.cell-domains` via an inner
  `.domain-list` wrapper, and added gap/alignment for certificate status badges
  in the Proxy Hosts table.
- Added vertical spacing for auth forms (`#setup-form`, `#login-form`) and host
  modal SSL sections (`.ssl-details`, `.manual-cert-fields`), and bottom spacing
  for `#auth-error` and `.view-alert`.
- Switched 3-field form grids to balanced 3-column layouts (`.form-grid-3`,
  `.form-grid-upstream`), improved narrow-screen masthead wrapping, and
  sharpened input hover borders.
- Added missing Turkish and German translations (`none` and update status
  labels) and synced `document.documentElement.lang` on language switch.

## [0.3.0] - 2026-12-30

### Changed

- Dashboard automatically checks for updates when it loads and the
  **Software update** card is placed directly below the overview stats, so the
  **Update to vX.Y.Z** button is visible without an extra click or scrolling.
- The update confirmation text now notes that managed Linux services restart
  automatically while other setups need a manual restart (tr/de translated).
- Version bump for release/update-flow testing.

## [0.2.9] - 2026-12-30

### Changed

- Version bump for end-to-end verification of the admin-UI self-update flow
  (v0.2.8 automatic service restart). No functional changes.

## [0.2.8] - 2026-12-30

### Added

- **Automatic restart after admin-UI self-update:** service-managed Linux
  installs set `RWAF_MANAGED=1`. systemd unit now uses `Restart=always`; the
  OpenRC script uses `supervisor="supervise-daemon"` with
  `respawn_delay=1`/`respawn_max=0`/`respawn_period=5`. When `POST /api/update`
  replaces the binary in a managed service it returns `restarting: true`,
  requests Pingora's graceful shutdown (≈6s), and exits cleanly so the
  supervisor restarts the new binary. The admin UI shows the restarting state,
  polls for the new process and reloads. Non-managed runs/Windows keep the
  manual restart instruction (`restarting: false`).
- `install.sh --update` now refreshes the service unit/script (so existing
  installs get auto-restart and the new supervisor settings on their next
  installer update).

### Changed

- `UpdateResult` gained `restarting: bool`; `AdminState::with_restart_trigger`
  wires the managed-service restart channel from `main`.
- Systemd/OpenRC service templates and README/AGENTS updated; version bumped to
  v0.2.8.

## [0.2.7] - 2026-12-30

### Added

- **Proxy host enable/disable:** `ProxyHost` now has an `enabled` flag
  (`serde(default = true)` for compatibility). Disabled hosts are skipped by
  `RouteTable`, so their domains fall back to the embedded default route. The
  admin API accepts `enabled` on create/update; the Proxy Hosts table shows an
  enabled/disabled **Status** badge with an **Enable/Disable** row action, and
  the host modal has a **Proxy host enabled** checkbox.
- **Admin UI localization:** Turkish (Türkçe), English and German (Deutsch)
  translations for the admin SPA, with a language selector on the login screen
  and masthead. Initial language follows `navigator.language`; the choice is
  persisted in `localStorage` (`rwaf.lang`). Static HTML labels, JS-rendered
  views, modals, validation messages and toasts are translated.
- Dashboard/detail labels, confirmation texts and status badges localized.
- Added a route-table unit test proving disabled hosts are not routed and doc
  updates for both features.

## [0.2.6] - 2026-12-30

### Added

- Proxy host form now exposes an **Enable SSL certificate** toggle with a
  **Certificate source** selector: **Let's Encrypt (ACME)** or **Manual SSL
  certificate**. Let's Encrypt reuses a matching active/pending ACME
  certificate or requests HTTP-01 issuance for the host domains on save;
  Manual lets you pick an uploaded manual certificate or paste a new
  certificate/key pair inline (uploaded for the host domains before linking).
  Replacing a host's certificate deletes the previous certificate when it is
  not shared by another host, and new orphan certificates are cleaned up if
  saving the host fails.
- README documents the proxy host SSL source workflow.

## [0.2.5] - 2026-12-30

### Fixed

- `install.sh` preserves arguments across the `sudo`/`doas` re-exec: option
  parsing runs inside a function so the original `"$@"` is still passed to the
  elevated process. Previously `--update`, `--version`, `--prefix`, etc. were
  dropped when a service install elevated from a non-root shell.

## [0.2.4] - 2026-12-30

### Changed

- `web.listen` is no longer restricted to loopback addresses (removed the
  validation and `src/web.rs` startup check, matching `admin.listen`). Both the
  embedded web server and the admin listener can bind `0.0.0.0` (e.g.
  `0.0.0.0:9001` / `0.0.0.0:9090`) or any interface address.
- `config.example.json` and local `config.json` now bind `web.listen` to
  `0.0.0.0:9001` and `admin.listen` to `0.0.0.0:9090`; README/AGENTS note that
  exposing plain HTTP admin on `0.0.0.0` should be firewall/TLS protected.
- Config/web tests updated for non-loopback listeners.

## [0.2.3] - 2026-12-30

### Changed

- `install.sh` is now POSIX `sh` compatible (`#!/bin/sh`): removed bash-only
  constructs (`pipefail`, `BASH_SOURCE`, `local`, `EXIT` trap, `bash -c`).
  Alpine/BusyBox default `/bin/sh` runs it without `bash` installed, including
  the piped `curl ... | sh` one-liner and self-elevation (uses `sudo` or `doas`).
- README Linux/Alpine one-liners and installer examples use `sh`.

## [0.2.2] - 2026-12-30

### Changed

- `install.sh` now self-elevates: when a service setup needs root it re-runs
  itself via `sudo` (`bash install.sh`, `./install.sh`, and piped
  `curl ... | bash`; piped mode fetches itself to a temporary file and removes
  it afterwards). Local `--no-systemd` installs still never require root.
- `install.sh` appends standard sbin directories to `PATH` so OpenRC/systemd
  detection and service commands work from non-root login shells (Alpine's
  default user `PATH` excludes `/sbin`).
- README quick start now recommends a single `curl ... | bash` line for Linux
  and Alpine without a `sudo` prefix.

## [0.2.1] - 2026-12-30

### Added

- Alpine/OpenRC service support in `install.sh`: detects systemd vs OpenRC,
  writes `/etc/init.d/rwaf` (`command_user="rwaf:rwaf"`,
  `capabilities="^cap_net_bind_service"` with a `start_pre` `setcap` fallback,
  pidfile `/run/rwaf.pid`, logs `/var/log/rwaf/rwaf.log` in a `rwaf`-owned
  directory), enables it with
  `rc-update add rwaf default`, starts it with `rc-service`, and restarts via
  `rc-service rwaf restart` on `--update`. `adduser`/`addgroup` fallbacks cover
  BusyBox-based Alpine user creation. Systems with neither systemd nor OpenRC
  fall back to the local layout.
- Admin update message and README mention `rc-service rwaf restart` alongside
  systemd/Windows restart commands.
- Pingora graceful shutdown is bounded to a 5s grace period + 5s runtime
  shutdown timeout (down from the 300s default), so service stop/restart and
  `--update` complete promptly; systemd unit sets `TimeoutStopSec=15` and the
  OpenRC script sets `retry="TERM/15/KILL/5"`.

## [0.2.0] - 2026-12-30

### Added

- Linux installer (`install.sh`): architecture + libc (`gnu`/`musl`) detection
  (x86_64, aarch64, armv7l; Alpine/musl selects static musl assets), release
  download, binary/config/data installation, `rwaf` system user, systemd unit
  with `CAP_NET_BIND_SERVICE` (falls back to local layout when systemd is
  absent, e.g. Alpine/OpenRC), and `--version`, `--prefix`, `--config-dir`,
  `--data-dir`, `--no-systemd`, `--update` options. Systemd installs place the
  real binary under `$PREFIX/lib/rwaf/rwaf` (owned by `rwaf` so admin
  self-update can replace it) with `$PREFIX/bin/rwaf` symlink.
- Windows installer (`install.ps1`): x64 release download, `Program Files` /
  `ProgramData` installation, `config.json` creation with absolute state path,
  data directory ACL restricted to SYSTEM/Administrators, `run-rwaf.cmd`
  launcher, and `rwaf` boot Scheduled Task (`-Version`, `-InstallDir`,
  `-DataDir`, `-NoTask`, `-Update` options). `-Update` stops the task, replaces
  the binary, keeps config/state and restarts the task.
- Version visibility: `rwaf --version` / `-V` / `version` prints the version;
  `/api/status` includes `version`; admin masthead shows `rwaf v<version>`.
- Admin self-update action: `GET /api/update/status` checks the latest GitHub
  release against the running version; `POST /api/update` (auth + CSRF)
  downloads the platform archive, extracts only the binary with size caps,
  atomically replaces it (Unix temp+rename, Windows move-aside+replace), and
  reports `restart_required`; Dashboard has a Software update card. No automatic
  process restart. `ureq` (rustls-no-provider + ring provider), `tar`,
  `flate2`, and `zip` added via `cargo add`.
- GitHub Actions `release.yml`: added musl/Alpine static targets
  (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`) alongside the glibc and Windows builds.
- Self-update asset selection is libc-aware (gnu vs musl on Linux); pure mapping
  helper tested across all supported combinations.
- GitHub Actions `cargo-update.yml`: weekly (and manual) `cargo update`, runs
  fmt/clippy/tests, opens a `chore/cargo-update` PR.
- `README.md` (features, quick start, configuration, admin UI, certificates,
  security, installers, CI/release, troubleshooting, architecture docs).
- `CHANGELOG.md`.
- Release archives now include `README.md`, `CHANGELOG.md`, install scripts and
  `dev.sh` where applicable.

### Documentation

- `AGENTS.md` updated with GitHub Actions workflow notes.

## [0.1.0] - 2026-12-29

### Added

- Initial pure-Rust WAF + reverse proxy on Cloudflare Pingora:
  - TLS termination via `rustls`; HTTP/HTTPS edge listeners; HTTP/2 on HTTPS.
  - IP blocklist and GCRA rate limiting (`governor` + `dashmap`), dynamic
    rule/rate/blocklist reload.
  - Anti-bypass normalization (percent-decoding up to 3 rounds, query `+`
    handling, borrowed fast path).
  - WAF engine with Aho-Corasick prefilter, linear-time `RegexSet` deep rules,
    anomaly scoring, threshold blocking, builtin scanner/SQLi/XSS/LFI/RCE rules,
    structured JSON block logging and `X-Request-Id`.
- Embedded Axum web server (default loopback upstream) in the same process.
- Managed edge proxy for Nginx Proxy Manager / Caddy-like administration:
  - Separate admin Axum listener with first-run admin setup (Argon2 PHC hash),
    in-memory session cookie (`HttpOnly`, `SameSite=Strict`), CSRF token header,
    per-IP login rate limit (5/min), 256-byte password cap, embedded SPA admin
    UI (Dashboard, Proxy Hosts, SSL Certificates, Settings) with no npm build.
  - Proxy Hosts CRUD (domains, HTTP/HTTPS upstream, certificate selection,
    per-host WAF toggle), host routing via `Host` header and HTTP/2 `:authority`,
    default fallback to embedded web server.
  - SSL certificate management: custom PEM upload with expiry/SAN/key-match
    validation, Let's Encrypt HTTP-01 issuance via `instant-acme` (ring, no
    aws-lc) + `rcgen` CSR, ACME challenge path interception before WAF/rate
    limit (unknown tokens 404), pending/active/error records, automatic renewal
    (30-day window, 12h loop; failed renewal keeps active cert usable), ACME
    directory-change account recreation.
  - Dynamic rustls SNI resolver over `ArcSwap<CertStore>` (fail closed for
    unknown/empty SNI); host/certificate domain coverage validation.
  - Live-editable WAF/rate-limit/blacklist/rules settings persisted in
    `AppState`; `Runtime::mutate` serializes admin and background ACME
    mutations (validate → build → persist → atomic swap).
  - JSON and redb persistence backends (`storage.backend`), atomic temp writes
    with unique names, enforced `0600` permissions on Unix.
  - Pure Rust dependency set added via `cargo add` (`pingora`, `axum`, `tokio`,
    `rustls`, `instant-acme`, `rcgen`, `redb`, `argon2`, `getrandom`,
    `x509-parser`, `rustls-pemfile`, etc.).
- `dev.sh` launcher: builds, applies `CAP_NET_BIND_SERVICE` with `setcap` and
  runs with config selection (`--release`, `RWAF_CONFIG`, `RWAF_NO_SETCAP`).
- `AGENTS.md` project rules for AI agents (hard constraints incl. `cargo add`
  only, zero `unsafe`, no production `unwrap`/`expect`, pure-Rust policy,
  mandatory memo MCP, config.example sync rule, architecture/module map).
- GitHub Actions:
  - CI workflow (`ci.yml`): fmt, clippy, tests, admin JS syntax check.
  - Build & Release workflow (`release.yml`): cross-compiled Linux releases for
    `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
    `armv7-unknown-linux-gnueabihf`, native `x86_64-pc-windows-msvc`; artifacts
    on every push, GitHub Release assets on `v*` tags.
- Documentation: design and implementation plan under `docs/`.

### Fixed

- HTTP/2 proxied requests now resolve the proxy host from the `:authority`
  (`uri.host()`) fallback when the `Host` header is absent.
- Concurrent admin/ACME state updates are serialized through a Runtime lock;
  JSON state temp files use unique names and `0600` permissions.
- Admin login rate limiting is keyed by client IP (not attacker-controlled
  username); password length capped before Argon2 verification.
- ACME account credentials are recreated when `acme.directory_url` changes.
- Certificate upload rejects mismatched cert/key pairs, expired certificates,
  and SAN/domain mismatches; host certificate references must cover host domains.
- redb file permissions are enforced on Unix (errors propagated, not silently
  ignored).

### Security

- No default admin account/password; Argon2 password hashing; CSRF required on
  mutating admin endpoints; session cookie `HttpOnly; SameSite=Strict`; private
  keys and ACME credentials excluded from API responses/logs; state files
  restricted to owner (`0600`) on Unix.
- `#![forbid(unsafe_code)]` in both crate roots; zero production
  `unwrap`/`expect`.
