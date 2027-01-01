# AGENTS.md — rwaf

Project rules and working constraints for AI coding agents in this repository.
Original rule source: `pure_rust_waf_reverse_proxy_yz_kurallar.md` (kept alongside this file).

## Role

You are a Senior Rust Systems Engineer working on a high-performance, memory-safe,
security-focused application: a **Pure Rust WAF + managed edge proxy + web server
in one application** built on Cloudflare Pingora. In this project the edge
proxy/WAF, the embedded web application, the admin server, and the ACME renewal
worker run in the same binary/process; no nginx, caddy, or external reverse proxy
is used. All work must obey the hard constraints below without exception.

## Persistent memory (memo MCP) — mandatory

- Always use the **memo MCP server** (`memo_*` tools) as the primary persistent memory:
  `memo_mem_save`, `memo_mem_search`, `memo_mem_context`, `memo_mem_session_summary`,
  `memo_rag_search`, `memo_rag_query`, `memo_rag_ingest`.
- Before architecture, design, or non-trivial code decisions, consult the knowledge
  base: `memo_rag_search` / `memo_rag_query`, then `memo_mem_search` / `memo_mem_context`.
- Proactively call `memo_mem_save` (without waiting to be asked) after decisions,
  conventions, bugfixes, feature work, discoveries, config/environment changes, or
  user confirmations/preferences. Use stable `topic_key` values for evolving topics
  and resolve `judgment_required` conflicts with `memo_mem_judge`.
- Ingest durable knowledge (architecture decisions, rules, conventions, bugfixes)
  into RAG with `memo_rag_ingest` using a stable `doc_id`.
- Before ending a session (or saying "done"), call `memo_mem_session_summary` with
  goal, instructions, discoveries, accomplished, next steps, and relevant files.
- If memo MCP tools are unavailable in a session, fall back to Engram (`mem_*`) and
  note the fallback explicitly. Never skip persistence silently.

## Non-negotiable hard constraints

### A. Dependency management (`Cargo.toml`)

1. **Never hand-edit `Cargo.toml` `[dependencies]`.** Do not manually write package
   names or versions. New crates/features are added only with `cargo add <crate>`
   (plus `--features` when needed, e.g.
   `cargo add tracing-subscriber --features json,env-filter`).
2. Give the `cargo add ...` command before touching the related files.
3. **Pure Rust policy.** Never propose or add `openssl-sys`, libpcre, or C-based
   crypto/matching libraries. TLS must use `rustls` (Pingora's `rustls` feature);
   rule matching uses pure-Rust `regex` and `aho-corasick`. Approved dependency set:
   - `pingora` (features `lb`, `proxy`, `rustls`)
   - `async-trait`, `axum`, `tokio` (feature `full`), `bytes`
   - `governor`, `dashmap`
   - `aho-corasick`, `regex`, `percent-encoding`
   - `tracing`, `tracing-subscriber` (features `json`, `env-filter`)
   - `serde` (feature `derive`), `serde_json`, `arc-swap`
   - `argon2`, `getrandom` (admin password hashing and session/CSRF tokens)
   - `redb` (pure-Rust embedded storage backend), `x509-parser`, `rustls-pemfile`
   - `rustls` (features `ring`, `logging`, `std`, `tls12`), `rcgen`
   - `instant-acme` (features `hyper-rustls`, `ring`; pure-Rust ACME client)
   - `ureq` (`rustls-no-provider`, `rustls-webpki-roots`, `gzip`; ring provider
     installed at runtime), `tar`, `flate2` (`zlib-ng`), `zip`
     (`deflate-flate2`) for the admin self-update downloader/extractor
   - `brotli` (`3.5.0`) for `br` response body inspection decoding;
     `tokio-rustls` (features `ring`, `tls12`, `logging`) and `webpki-roots` for
     HTTPS upstream HTTP health probes
   - Dev-only: `tower` (feature `util`) for Axum router tests
   - Note: transitive pure-Rust `openssl-probe` (from `rustls-native-certs`) is
     allowed — it does not link OpenSSL. Banned remain `openssl-sys`/libpcre/
     BoringSSL/C-based libraries. Never hand-edit Cargo.toml to remove it.

### B. Memory safety

1. **Zero `unsafe`.** No `unsafe { ... }` block, `unsafe fn`, or `unsafe trait`
   implementation anywhere in this project.
2. `#![forbid(unsafe_code)]` must be the first attribute at the top of both
   `src/lib.rs` and `src/main.rs`.
3. **No panics in production code paths** (request handling, config, startup,
   `request_filter`, etc.). Do not use `.unwrap()` or `.expect()`; handle all
   errors with `Result`/`Option`, `?`, and safe fallbacks. `.unwrap()`/`.expect()`
   are allowed only inside `#[cfg(test)]` test code.

### C. Language and output standards

- Code, identifiers, comments, docs, config keys, commit messages, and logs are
  written in **English** (neutral/professional register).
- Commit messages: **Conventional Commits** only (e.g. `feat:`, `fix:`, `chore:`,
  `docs:`). **Never** add AI attribution or `Co-Authored-By`.
- Modular structure: keep logic out of `main.rs`; keep concerns separated by module.

## Architecture (current design)

Single process, single binary:

1. **Pingora edge listeners** — `http_listen` (plain HTTP) and/or `https.listen`
   (rustls TLS termination with HTTP/2 enabled) on configurable addresses. HTTPS
   uses `DynamicCertResolver` (SNI lookup over `ArcSwap<CertStore>`); handshakes
   fail closed for SNI names with no active matching certificate. There are no
   static cert/key paths in config. Ports 80/443 are privileged: require
   `CAP_NET_BIND_SERVICE` (systemd `AmbientCapabilities`), `setcap`, root, or a
   front load balancer.
2. **WAF / protection pipeline** — every incoming request is processed in order:
   - TLS termination (rustls + Pingora dynamic SNI resolver).
   - ACME HTTP-01 challenge path `/.well-known/acme-challenge/<token>` is
     intercepted before blacklist/rate-limit/WAF and answered directly from the
     shared `AcmeChallenges` map (unknown tokens return `404`).
   - Client IP blocklist, periodic remote IP threat feeds (`spamhaus_drop` /
     `plain`, cached last-good lists, `ip_feed` 403 reason, allowlist
     precedence), and GCRA rate limiting via `DynamicGuard` (`dashmap` +
     `governor`, no `Mutex<HashMap>`); blocklist/feed → `403 Forbidden`; rate
     limit → `429 Too Many Requests` (before upstream).
   - Anti-bypass normalization: repeated percent-decoding of URL path, query and
     header values (max 3 rounds), query `+` → space; borrowed fast path when no
     decoding applies. Baseline scan variants add path dot-segment/slash
     normalization, null-byte removal, HTML entity decoding, `%uXXXX`/JS escape
     decoding, comment obfuscation variants, fullwidth/zero-width/homoglyph
     folding and whitespace collapsing for every scanned field.
   - Request body inspection also decompresses `Content-Encoding: gzip`/
     `x-gzip`, `br`, and `deflate` bodies bounded by the inspection limit;
     truncated captures decode best-effort, completed malformed streams return
     `400` reason `invalid_content_encoding`. The forwarded body is unchanged.
   - Host routing: `Host` header lookup in `RouteTable` (port stripped, exact
     case-insensitive match) selects the upstream host and per-host WAF toggle;
     per-host `path_routes` select the longest segment-boundary prefix pool
     (else default pool).
   - Rule engine: `aho-corasick` O(n) prefilter for signatures/forbidden
     user-agents/simple payloads; linear-time `regex` (`RegexSet`) deep analysis
     for SQLi/RCE/XSS/LFI; per-rule anomaly scoring; block when score ≥ threshold.
     Rules may declare per-rule transformation pipelines (`normalize::Transform`),
     paranoia levels (`paranoia_level` 1–4 global with per-domain override), and
     CRS metadata (`crs_id`); `src/crs.rs` parses bounded OWASP CRS `SecRule`
     subsets via `POST /api/crs/import` and reports skipped constructs.
     WAF settings and per-domain `waf_policy` engines are reloaded live.
   - Honeypot: when enabled, WAF-blocked (or score ≥ `honeypot.score_threshold`)
     requests are silently routed to the decoy upstream with
     `X-Rwaf-Honeypot: 1` and logged as `action: "honeypot"`. `honeypot.trap_paths`
     route matching paths with reason `honeypot_trap`; optional `auto_blacklist`
     adds the client IP to a `DynamicGuard` in-memory ban (`blacklist_ttl_secs`,
     default 3600, `null` = until restart) and banned clients get `403` reason
     `honeypot_ban` (allowlist takes precedence). Optional embedded decoy server
     (`honeypot.embedded_server.enabled`, `listen` default `127.0.0.1:9999`,
     selected via `honeypot.use_embedded`) is managed live by
     `src/honeypot.rs` (`HoneypotController` + background `server_loop` started in
     `main`); it serves only a static decoy page, records hit/last-hit stats,
     reports status via `GET /api/honeypot/status`, and starts/stops/rebinds
     through `Runtime::apply` without restart.
   - Upstream selection (`upstream_peer`): selected default/path pool picks a
     smooth weighted round-robin healthy endpoint (`ProxyHost.upstream_weight` /
     `PathRoute.upstream_weight` and `UpstreamTarget.weight`, 1–1000), applies
     optional strict HTTP/2 upstream (`ProxyHost.upstream_http2` /
     `PathRoute.upstream_http2`: ALPN h2 over TLS, h2c for cleartext gRPC; default
     HTTP/1.1), per-pool timeouts, Pingora connection
     pool tuning (`settings.connection_pool`: idle timeout and TCP keepalive),
     and configures
     HTTPS with optional SNI, custom CA, mTLS client cert/key, and explicit
     `insecure_skip_verify` (disables backend cert/hostname verification for
     that host/path pool); connect failures mark the endpoint unhealthy and
     retry the next untried endpoint.
     Background health checks (`routes::health_check_loop`) run TCP connect
     probes by default, or HTTP `GET` probes when a host configured
     `health_check_http` (`path`, optional `expected_status` 200–399 default,
     optional `host`), using `tokio-rustls` with verified webpki roots, custom
     CA, and mTLS for HTTPS upstreams.
   - Outbound request filter (`upstream_request_filter`): strips spoofable /
     configured headers, overwrites `X-Real-IP`, `X-Forwarded-For`,
     `X-Forwarded-Proto`, `X-Forwarded-Host`, and writes the UUIDv4
     `X-Request-Id` (same ID in response, block pages, logs, and backend).
   - Response protection: `upstream_response_filter` replaces backend `5xx`
     bodies with a sanitized rwaf HTML/JSON error page (status preserved,
     `X-Request-Id`, upstream body headers stripped); `fail_to_proxy` returns the
     same sanitized HTML/JSON error page for upstream connect/timeout/internal
     proxy failures (with configured security headers and `X-Request-Id`);
     `response_filter` strips version headers and injects configured security
     headers; `response_body_filter` buffers inspectable text/HTML/JSON/XML/JS
     responses up to `max_inspect_bytes`, stream-decodes `gzip`/`x-gzip`, `br`
     and `deflate` bodies (removing `Content-Encoding` and stale
     `Content-Length`), detects card/API-key/private-key/stack-trace/DB-error
     leaks (`resp-leak-*`), masks matches in place (`mask`) or logs only
     (`monitor`) with `reason: "response_leak"`. Unknown encodings are skipped.
   - Allow or block: matched host routes are forwarded to the configured upstream
     pool; unmatched hosts fall back to the embedded web server. Blocked requests
     return `403` and a structured JSON log containing `request_id`, `client_ip`,
     `reason`, `risk_score`, `matched_rules`, and `X-Request-Id`. Every completed
     or blocked request is recorded in `LogStore` and evaluated by
     `AlertManager` for block-burst, watched-reason, and new-attacker-IP alerts
     (webhook/Telegram delivered asynchronously with cooldown and history).
3. **Embedded Axum web server** — served by `src/web.rs` inside the same process,
   bound to `web.listen` (e.g. `0.0.0.0:9001` or `127.0.0.1:9001`; any bind
   address is allowed). It is the default upstream for requests with no matching
   proxy host.
4. **Separate admin Axum listener** — served by `src/admin.rs` on `admin.listen`
   with single-admin login (Argon2 password hash, no default password; first-run
   setup via `/api/setup`), in-memory session cookie (`HttpOnly`, `SameSite=Strict`),
   CSRF header on mutations, login rate limiting, JSON API for hosts/certificates/
   settings (including response protection), and the embedded SPA assets from
   `admin-ui/`. Plain HTTP on any bind
   address is allowed (login + CSRF protected); with `0.0.0.0` exposure restrict
   access via firewall and use TLS/SSH tunnel or a front proxy for remote admin.
5. **Persistent state and live apply** — `AppState` (admin account, proxy hosts
   with enabled/upstream pools/path routes/backend TLS/mTLS/health check config/
   WAF policies, certificates with private keys,
   WAF/rate-limit/header/honeypot/GeoIP/JS challenge/Security-header/
   response-inspection settings, ACME credentials) is persisted through
   `StateStore` selected by `storage.backend` (`json` or `redb`), written
   atomically with `0600` permissions. `Runtime::apply` validates and compiles
   all derived components before persisting, then atomically swaps the state
   snapshot, `RouteTable`, `CertStore`, `WafEngine` and `DynamicGuard`
   (`ArcSwap`/live reload) without restart. `Runtime::reload_from_store`
   reloads externally edited state without re-persisting; `main` runs a 2s
   state-file watcher and a Unix `SIGHUP` handler for immediate reload (invalid
   files are logged and ignored). Logs (ring + `logs.redb`) are separate;
   request logs carry UUIDv4 `request_id`.
6. **ICAP client and server** — optional global `settings.icap.client` sends
   requests through an external ICAP server (`REQMOD`, allow 204 / modified
   request headers / encapsulated HTTP block response) and response bodies
   through `RESPMOD` (body replacement; response status/header changes not yet
   applied; sync blocking call in response body filter for the initial pass).
   `config.json` `icap.listen` starts the built-in ICAP server (OPTIONS/REQMOD
   WAF block or allow/RESPMOD response leak masking).
7. **Logging and optional syslog** — structured JSON tracing logs go to
   stdout (journald / OpenRC log file), request logs stay in the ring buffer +
   `logs.redb` with Admin Logs/export/alerts, and an optional live-reloaded
   syslog sink (`settings.syslog`) forwards application and/or request logs over
   UDP, TCP, or TLS (RFC5424 or raw JSON). The syslog worker is asynchronous and
   bounded; failures never block requests and never disable existing logs.
8. **ACME HTTP-01 issuance and renewal** — ACME account email and directory URL
   live in persisted `AppState.acme` (Admin → Settings → Let's Encrypt / ACME;
   legacy `config.json` `acme` seeds state only when state has no ACME block).
   `Runtime::acme_config` reads the live state. `src/acme.rs` creates/restores
   the ACME account, runs HTTP-01 orders using the shared challenge map, stores
   pending/active/error certificate records, and drives a background renewal
   loop (initial delay 60s, then every 12h; renews active ACME certs within 30
   days). `main` spawns the renewal loop on a dedicated Tokio runtime kept alive
   for the process.
9. **Startup order** — initialize JSON tracing → load config (`RWAF_CONFIG` env or
   `./config.json`) → open state store → `Runtime::load` (state defaults/validate,
   build routes/certs/WAF/guard) → build proxy → start embedded web server → start
   admin server → spawn ACME renewal, IP feed refresh, optional ICAP server
   listener, health-check, state-file watcher and `SIGHUP` reload tasks on the
   background runtime → start Pingora server
   (HTTP/HTTPS listeners) → `run_forever`. Startup failures return/log structured
   errors, not panics. When `RWAF_MANAGED=1` (installer service units) a
   successful admin-UI self-update triggers a graceful Pingora shutdown through
   a watch channel; systemd (`Restart=always`) / OpenRC (`supervise-daemon`)
   respawn the new binary automatically.

### Configuration schema (`config.json` / `config.example.json`)

Bootstrap-only schema (`serde(deny_unknown_fields)`):

- `http_listen`: optional `SocketAddr` for the plain HTTP edge listener (e.g.
  `0.0.0.0:80` in production, `127.0.0.1:18080` locally).
- `https`: optional `{ listen }` for the TLS edge listener (e.g. `0.0.0.0:443` in
  production). Certificates come from the dynamic resolver (uploaded or ACME).
- `web`: `{ listen }` — bind address for the embedded Axum default server (loopback
  or `0.0.0.0`).
- `admin`: `{ listen }` — address for the separate admin Axum listener (loopback or
  `0.0.0.0`; plain HTTP exposure on `0.0.0.0` should be firewall/TLS protected).
- `storage`: `{ backend: "json" | "redb", path }` — persisted `AppState` location;
  files are created with `0600` permissions and `data/` is gitignored.
- `acme`: optional legacy/bootstrap `{ email, directory_url? }`; imported into
  persisted `AppState.acme` once when the state has no ACME block, then Admin
  Settings owns ACME (email/directory URL persisted in state, live-applied).
  `directory_url` defaults to Let's Encrypt production; HTTP-01 requires
  `http_listen` reachable on port 80.
- `geoip`: optional `{ db_path }` for `.mmdb` country rules; `logs`: optional
  `{ path?, max_entries?, ring_capacity? }` for `logs.redb`/ring buffer;
  `icap`: optional `{ listen }` starts the built-in ICAP server listener.
- Validation: at least one of `http_listen`/`https` is required, `storage.path`
  non-empty, ACME email/directory URL non-empty when set.
- **WAF/rate-limit/header/honeypot settings are no longer in config.** Threshold,
  rules, rate limits, CIDR allow/block/trusted proxies, remote IP feeds
  (`ip_feeds` + cached last-good entries), syslog forwarding (`syslog`), ICAP
  client settings (`icap.client`), connection pool tuning (`connection_pool`),
  WAF mode/rule/body
  inspection, request header cleanup, honeypot, GeoIP country rules, JS challenge
  policy, response security headers, path-routed hosts, and backend TLS/mTLS
  live in persisted `AppState` and are edited via the admin UI/API; defaults
  apply on first run.
- **Admin first-run setup:** there is no default admin account or password; the
  first visit to the admin UI creates the single admin account (Argon2 hash stored
  in state).
- Certificate private keys and ACME account credentials are stored in the state
  file (`0600`), never returned by the API or logged.
- **Config example sync rule:** `config.example.json` is tracked in git and is the
  canonical template for every config setting. Whenever a setting/key is added to
  the config schema or local `config.json`, the same setting must also be added to
  `config.example.json` in the same change (keep the example valid and passing
  `Config::load`). Local `config.json` and runtime `data/` stay untracked/gitignored.

Known non-goals for v1: periodic rate-limiter eviction, connection draining on
pool replacement, TCP/UDP streams, and advanced dashboard statistics beyond the
current log analytics/alert summaries. See `roadmap.md` for current progress and
deferred items.

## Module map

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Crate root, `#![forbid(unsafe_code)]`, module declarations |
| `src/main.rs` | `#![forbid(unsafe_code)]`, tracing JSON init, config load, store/runtime init, web + admin server start, background runtime tasks (ACME renewal, health checks, state-file watcher, SIGHUP reload, embedded honeypot server loop), Pingora server + HTTP/HTTPS dynamic SNI listeners |
| `src/config.rs` | Bootstrap JSON config (`serde`, `deny_unknown_fields`), validation, `ConfigError` |
| `src/state.rs` | Persisted `AppState` model (admin, hosts with enabled/path routes/upstream weight/HTTP2/TLS/HTTP health check, certificates, WAF/request-header/honeypot/GeoIP/challenge/security/response-inspection/alerting settings, ACME account settings/credentials), defaults, validation |
| `src/store.rs` | `StateStore` trait, JSON and redb backends, atomic writes, `0600` permissions, `open_store` |
| `src/certs.rs` | PEM parsing, expiry parsing, `CertStore`, `DynamicCertResolver`, upstream CA/mTLS client key compilation, rustls client config for HTTPS health probes |
| `src/challenges.rs` | In-memory ACME HTTP-01 challenge token map |
| `src/routes.rs` | `RouteTable` from enabled proxy hosts, path-route longest-prefix matching, upstream pools (round-robin/failover), TCP/HTTP(S) health check loop, pool TLS/mTLS |
| `src/runtime.rs` | `Runtime` snapshot, live `apply` pipeline (validate → build → persist → swap routes/certs/WAF/guard/alerts), `acme_config` live state reader, `reload_from_store`, state-file watcher and SIGHUP reload loops |
| `src/feeds.rs` | Remote IP threat feed parsing (`spamhaus_drop`/`plain`), conditional HTTPS fetch, last-good cache status, manual/background refresh loop and live guard updates |
| `src/syslog.rs` | Optional async syslog sink (UDP/TCP/TLS, RFC5424/JSON), settings apply, tracing tee writer, structured request log forwarding |
| `src/icap.rs` | ICAP REQMOD/RESPMOD protocol parser/builder, async/sync client exchange, live client settings service, built-in ICAP server loop with WAF/response-leak handling |
| `src/honeypot.rs` | Embedded decoy honeypot HTTP listener controller/lifecycle (live start/stop/rebind, static decoy page, hit counters, status) |
| `src/admin.rs` | Admin Axum router/listener: setup/login/logout, sessions, CSRF, login rate limit, hosts/certificates/settings API, routing status API, ACME settings API, logs/analytics/export API, alert history/test API, embedded SPA assets |
| `src/acme.rs` | ACME account management, HTTP-01 issuance order flow, certificate status updates, renewal check/loop |
| `src/update.rs` | Version constant usage, GitHub release check, platform asset mapping, archive binary extraction, atomic binary replacement (self-update), `restarting` result flag |
| `src/geoip.rs` | Optional MaxMind `.mmdb` GeoIP country evaluation and live swap |
| `src/js_challenge.rs` | Stateless HMAC-SHA256 JS proof-of-work challenge tokens/cookies |
| `src/logs.rs` | Ring-buffer + `logs.redb` request log store, queries/stats, request-id search, incremental analytics, CSV export, async batched writer |
| `src/response.rs` | Negotiated block and sanitized 5xx/proxy error pages, request header sanitization, response security headers, response leak detection/masking, gzip/br/deflate streaming decoders and bounded one-shot request body decompression |
| `src/alerts.rs` | `AlertManager`: block-burst/watched-reason/new-IP alert rules, webhook + Telegram async delivery, cooldown/history, test alerts |
| `src/normalize.rs` | Percent-decoding, query `+` decoding, repeated-decode anti-bypass, borrowed fast path, rule-scoped transformation pipeline (`Transform`, `apply_transforms`) |
| `src/crs.rs` | Bounded OWASP CRS / ModSecurity `SecRule` subset importer with per-line skipped diagnostics and metadata mapping |
| `src/waf.rs` | `RuleSpec`, Aho-Corasick prefilter, `RegexSet` deep rules, anomaly scoring, live settings reload, builtin rules |
| `src/ratelimit.rs` | `governor` GCRA keyed limiter (DashMap-backed), sorted-range IP allow/block/feed sets, `DynamicGuard` live swap |
| `src/proxy.rs` | Pingora `ProxyHttp` impl: ACME challenge interception, request pipeline, WAF/GeoIP/JS challenge/honeypot routing, upstream_peer pool selection, upstream_request_filter header hygiene, response_filter security headers, upstream 5xx hiding, fail_to_proxy custom error pages, response_body_filter compressed leak masking, UUID `X-Request-Id`, structured logs |
| `src/fingerprint.rs` | JA4H HTTP request fingerprinting, TLS profile computation, and `FingerprintEngine` |
| `src/metrics.rs` | Prometheus text exposition renderer for `/metrics` |
| `src/cache.rs` | Bounded pure-Rust in-memory HTTP response cache (`GET`/`HEAD`, `Cache-Control`, eviction, purge, stats) |
| `src/access_list.rs` | Reusable host/path access lists (ordered IP/CIDR allow/deny, Argon2 HTTP Basic Auth, `satisfy_any`, header stripping) |
| `src/bots.rs` | Pure-Rust bot classification (`AhoCorasick`, 8 categories + custom overrides), live policy enforcement, bounded telemetry |
| `src/web.rs` | Embedded Axum default router + server lifecycle (`spawn_on`, bind errors surfaced cleanly) |
| `admin-ui/` | Embedded plain HTML/CSS/JS admin SPA (`index.html`, `i18n.js`, `app.js`, `styles.css`) with Türkçe/English/Deutsch i18n, compiled in via `include_str!` |
| `config.example.json` | Example bootstrap configuration |
| `README.md` / `CHANGELOG.md` / `roadmap.md` / `LICENSE` / `NOTICE` | User documentation, release notes, roadmap and Apache-2.0 license files |
| `install.sh` / `install.ps1` | Linux (systemd or OpenRC service / local) and Windows (Scheduled Task) release installers |
| `dev.sh` | Linux source-checkout launcher (build + setcap + run) |

## GitHub Actions

- `.github/workflows/ci.yml` — on pushes to `main` and pull requests: `cargo fmt --check`,
  `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, and
  `node --check admin-ui/app.js` on `ubuntu-latest`, plus `windows-check`
  (`windows-latest`, `cargo test --locked`) and `security-audit`
  (`cargo audit` via `taiki-e/install-action@cargo-audit`).
- `.github/workflows/release.yml` — on pushes to `main`, `v*` tags, and manual dispatch:
  builds release binaries for `x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu` (64-bit Raspberry Pi), `armv7-unknown-linux-gnueabihf`
  (32-bit Raspberry Pi), their musl/Alpine static counterparts
  (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`), and `x86_64-pc-windows-msvc`. Linux targets use
  `cross` (older glibc for Raspberry Pi OS compatibility). Archives contain the binary,
  `config.example.json`, and docs/scripts; artifacts upload on every run and `v*`
  tags publish them as GitHub Release assets.
- `.github/workflows/cargo-update.yml` — weekly (Monday 04:00 UTC) and manual
  `cargo update` on `ubuntu-latest`; verifies fmt/clippy/tests and opens a
  `chore/cargo-update` PR (Cargo.lock only).
- Adding a new deploy target: add it to the release matrix; keep ARM Linux
  compatibility (do not switch ARM builds to bleeding-edge native distro glibc
  without checking Raspberry Pi OS).

## Engineering and verification rules

- Performance: avoid unnecessary per-request heap allocation; prefer `&str`,
  `Cow`, and `Arc`/shared references. Compiled rules are built once, not per request.
- Match patterns must use linear-time `regex` (ReDoS-safe) and `aho-corasick`.
- Verify every change with:
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo test`
  - smoke tests via real HTTP requests when behavior changes.
- Do not start background servers without cleaning them up; stop local servers
  with `kill -9` or handle Pingora's graceful-shutdown window, and verify ports
  are free afterwards.
- Do not leave unused `#[allow(...)]` suppressions; fix warnings directly.
- Never hand-edit `Cargo.toml` versions, and never add AI attribution to commits.
- Direct implementation changes use the project's normal workflow; do not create
  SDD artifacts unless explicitly requested.
