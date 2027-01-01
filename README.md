# rwaf

[![CI](https://github.com/beyhano/rwaf/actions/workflows/ci.yml/badge.svg)](https://github.com/beyhano/rwaf/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**rwaf** is a pure-Rust WAF, managed edge proxy, and web server in a single
binary. It is built on Cloudflare Pingora and does **not** use nginx, caddy, or
any external reverse proxy. The admin panel, ACME worker, and web application
all run in the same process, and the admin frontend is embedded into the binary.

## Features

- **Single binary / single process:** Pingora edge (HTTP + HTTPS) + embedded
  Axum web server + separate admin Axum listener + ACME renewal worker.
- **Embedded admin SPA:** plain HTML/CSS/JS (`admin-ui/`) compiled in with
  `include_str!`; no Node/npm build and no external CDN assets. UI is localized
  in **Türkçe, English and Deutsch** with a language selector (auto-detects the
  browser language and remembers the choice).
- **WAF pipeline:** IP/CIDR blocklist, allowlist, trusted proxies (`ipnet`), and
  periodic remote IP threat feeds (Spamhaus DROP `CIDR ; SBL...` and plain
  IP/CIDR lists with conditional requests, last-good cache and allowlist
  precedence; sorted-range O(log n) lookup) with anti-spoofing
  `X-Forwarded-For` / `X-Real-IP` resolution, fixed-memory
  Count-Min Sketch rate limiting (`pingora-limits`) per IP and per URI
  (`ip + host + path`), request body size limits (`400`/`413`), anti-bypass
  multi-round percent-decoding normalization plus hardened scan variants
  (path dot/slash normalization, null-byte removal, HTML entities, `%uXXXX`,
  JS escapes, SQL comment obfuscation, fullwidth/zero-width/confusable folding),
  compressed request body decoding (`gzip`/`x-gzip`, `br`, `deflate`) bounded
  by the inspection limit with fail-closed malformed streams
  (`400 invalid_content_encoding`), targeted `aho-corasick` prefilter +
  linear-time `regex` deep analysis (`path`, `query`, `headers`, `user_agent`,
  `referer`, `cookie`, `body`), bounded pre-upstream body inspection, anomaly
  scoring with threshold, `Auto` / `CustomOnly` rule modes with builtin
  category toggles (`sqli`, `xss`, `lfi`, `rce`, `scanner`), per-rule
  transformation pipelines, paranoia levels (`paranoia_level` 1–4 with
  per-domain override), bounded OWASP CRS `SecRule` import (`POST
  /api/crs/import`, unsupported constructs reported as skipped), `Auto` /
  `Custom` / `Off` body inspection (`content_types`, `excluded_paths`), `Block` and
  `Monitor` modes, content-negotiated HTML/JSON block pages, response security
  header hardening (`response_filter`), response body leak masking/monitoring
  (`response_body_filter`, including gzip/br/deflate stream decoding) and
  sanitized custom upstream `5xx` / proxy error pages (`upstream_response_filter`,
  `fail_to_proxy`), outbound request header cleanup +
  authoritative forwarding headers and UUIDv4 `X-Request-Id`
  (`upstream_request_filter`), GeoIP `.mmdb` country filtering (`maxminddb`),
  stateless SHA-256 Proof-of-Work JS Challenge (`sha2` + `hmac`) with
  GeoIP/score-threshold/per-host triggers, non-blocking in-memory ring buffer +
  async `logs.redb` persistence with Live Logs UI, and structured JSON logs
  (`request_id`, `client_ip`, `reason`, `risk_score`, `matched_rules`,
  `X-Request-Id`), log analytics (`/api/logs` with 60-minute buckets and top
  IP/rule/path/reason breakdowns), CSV/JSON log export, webhook/Telegram
  alerting (block burst, watched reasons, new attacker IP) with alert history
  and test endpoint, plus optional built-in syslog forwarding (UDP/TCP/TLS,
  RFC5424 or raw JSON, application and/or request logs) alongside all existing
  logging sinks.
- **ICAP client and server (initial general REQMOD/RESPMOD):** the proxy can
  send requests (`REQMOD`) and responses (`RESPMOD`) to an external ICAP server
  with configurable host/port/service paths, timeout, body limit and
  fail-open/fail-closed policy. REQMOD supports allow (`204`), request
  header/method/target modifications, and encapsulated HTTP block responses;
  RESPMOD supports response-body replacement on `200` responses. The built-in
  ICAP server listener (`config.json` `icap.listen`) answers `OPTIONS`,
  `REQMOD` (WAF inspection → `204` or encapsulated `403`), and `RESPMOD`
  (response leak masking) using the live WAF settings. Initial pass limitations:
  request body replacement and ICAP-modified response status/headers are not
  applied yet.
- **Nginx Proxy Manager-like management:** Proxy Hosts CRUD (domain → upstream
  HTTP/HTTPS, multi-upstream round-robin failover with passive retry, active TCP
  or HTTP health checks and per-host timeouts, path-based routing to separate
  upstream pools, backend TLS with custom SNI/CA/mTLS, SSL certificate enable/source
  selection, per-host enable/disable, body limit override, WAF toggle, and
  per-domain WAF policy overrides), WAF/rate-limit/CIDR/rules/request-header/
  security-header/honeypot settings, SSL certificate upload, ACME HTTP-01
  issuance and automatic renewal.
- **Dynamic TLS:** SNI-based rustls certificate resolver over `ArcSwap<CertStore>`
  (unknown SNI fails closed); HTTP/2 enabled on the HTTPS listener.
- **Multiple listeners:** `http_listen` (plain HTTP) and/or `https.listen` (TLS)
  configured together; matched hosts are forwarded, unmatched hosts fall back to
  the embedded web server.
- **Version & self-update:** `rwaf --version` / `-V`; admin UI shows the running
  version and a Software update card that checks GitHub releases and replaces
  the binary. Under Linux service managers (systemd `Restart=always` / OpenRC
  `supervise-daemon`) the update triggers a graceful automatic restart and the
  UI waits for it; non-managed runs and Windows show the manual restart
  instruction. Installers support `--update` / `-Update`.
- **Automated dependency updates:** scheduled GitHub Actions workflow runs
  `cargo update`, verifies, and opens a PR.
- **Persistent state:** JSON or redb backend (`storage.backend`), atomic writes,
  `0600` permissions on Unix; includes admin account, proxy hosts, certificates
  (private keys), WAF settings, and ACME account.
- **Pure Rust policy:** no `openssl-sys`, libpcre, or C crypto beyond `ring`
  (already used by Pingora rustls); zero `unsafe` (`#![forbid(unsafe_code)]`);
  no `unwrap`/`expect` in production code.
- **Multi-arch releases:** x86_64 Linux, 64-bit Raspberry Pi (`aarch64`), 32-bit
  Raspberry Pi (`armv7`), Windows x86_64 — each in glibc (`gnu`) and musl
  (Alpine Linux / static) variants for Linux.

## Quick start

### Prebuilt release

**Linux (including Raspberry Pi):**

```bash
curl -fsSL https://raw.githubusercontent.com/beyhano/rwaf/main/install.sh | sh
```

No `sudo` prefix needed: when a service setup requires root, the script
re-runs itself with `sudo` or `doas` (for local saved copies `sh install.sh` and
`./install.sh` work the same way). It is POSIX `sh` compatible, so Alpine/BusyBox
runs it without `bash` installed. The script detects the architecture (`x86_64` / `aarch64` / `armv7l`) **and the
libc** — on Alpine Linux / musl systems it downloads the `*-linux-musl*`
(static) asset instead of the glibc one — installs `/usr/local/bin/rwaf`, creates
`/etc/rwaf/config.json` (from `config.example.json`) and `/var/lib/rwaf`, creates
a system `rwaf` user, and installs a native service: a **systemd** unit with
`AmbientCapabilities=CAP_NET_BIND_SERVICE`, `Restart=always`,
`RWAF_MANAGED=1`) on systemd systems, or an **OpenRC** service
(`/etc/init.d/rwaf`, `supervisor="supervise-daemon"` with respawn,
`capabilities="^cap_net_bind_service"` + `setcap` fallback, logs in
`/var/log/rwaf/rwaf.log`, `RWAF_MANAGED=1`) on Alpine/OpenRC systems, then
starts it. `--update` also refreshes the service unit/script so admin-UI updates
restart automatically.
If neither init system is detected (e.g. containers), it prints a warning and
continues with the local layout (no service); run the binary manually or provide
your own init script.

Options: `--version v0.14.1`, `--prefix DIR`, `--config-dir DIR`,
`--data-dir DIR`, `--no-systemd` (local/user install without a service),
`--update` (see Version and self-update).

**Windows (x64):**

```powershell
irm https://raw.githubusercontent.com/beyhano/rwaf/main/install.ps1 -OutFile install.ps1
.\install.ps1
```

Run from an elevated PowerShell. The script downloads the Windows release zip,
installs `rwaf.exe` under `%ProgramFiles%\rwaf`, stores config/state under
`%ProgramData%\rwaf`, locks the data directory ACL to SYSTEM/Administrators,
creates `run-rwaf.cmd`, and registers/starts a `rwaf` Scheduled Task that runs
at boot as SYSTEM (`-NoTask` skips the task; `-Version v0.14.1` pins a release;
`-InstallDir`/`-DataDir` override paths).

**Alpine Linux (musl):**

```bash
curl -fsSL https://raw.githubusercontent.com/beyhano/rwaf/main/install.sh | sh
# auto-selects *-linux-musl* asset, installs the OpenRC service, and asks sudo itself when needed
# or directly: wget https://github.com/beyhano/rwaf/releases/latest/download/rwaf-x86_64-unknown-linux-musl.tar.gz
```

Musl binaries are statically linked; they also run on glibc distros. The
self-update action selects the musl asset on musl-based systems. Alpine uses
**OpenRC**: the installer writes `/etc/init.d/rwaf`, enables it with
`rc-update add rwaf default`, and starts it (`rc-service rwaf start`). The
service runs as user `rwaf` with ambient `cap_net_bind_service` (plus a
`start_pre` `setcap` fallback), writes logs to `/var/log/rwaf/rwaf.log`, and is
restarted on update with `rc-service rwaf restart`. Alpine containers without an
init system fall back to the local layout (`--no-systemd` works explicitly too).

**Manual archive use:**

```bash
# glibc: rwaf-x86_64-unknown-linux-gnu.tar.gz / rwaf-aarch64-unknown-linux-gnu.tar.gz / rwaf-armv7-unknown-linux-gnueabihf.tar.gz
# musl/Alpine: rwaf-x86_64-unknown-linux-musl.tar.gz / rwaf-aarch64-unknown-linux-musl.tar.gz / rwaf-armv7-unknown-linux-musleabihf.tar.gz
tar -xzf rwaf-aarch64-unknown-linux-musl.tar.gz
cp config.example.json config.json
sudo setcap cap_net_bind_service=+ep ./rwaf   # required for ports 80/443 on Linux
./rwaf
```

### From source

```bash
cargo build --release
./target/release/rwaf
```

On Linux, `./dev.sh` builds (debug by default, `--release` supported), applies
`CAP_NET_BIND_SERVICE` with `setcap`, and runs `rwaf` with `config.json`
(or `RWAF_CONFIG`). `RWAF_NO_SETCAP=1 ./dev.sh` skips `setcap` for high ports.

## First-run admin setup

1. Open the admin panel: `http://127.0.0.1:9090` (default `admin.listen`).
2. The first visit shows the **Setup** screen. Create the single admin account
   (Argon2 password hash stored in state; there is no default password).
3. Use the screens:
   - **Dashboard** — host/certificate counts and certificates expiring within 30 days.
   - **Proxy Hosts** — add domain → upstream mappings (scheme/host/port,
     optional **Upstream HTTP/2 (gRPC/h2c)** per host and per path route,
     additional failover upstreams, per-host connect/read/write timeouts,
     health-check interval with optional HTTP probe path/expected status/Host
     header, path-based routing pools, backend TLS/mTLS/SNI,
     SSL certificate toggle with source **Let's Encrypt (ACME)** or **Manual SSL
     certificate**, WAF on/off and per-domain WAF policy, host enabled/disabled),
     edit, delete. Each row shows status/certificate/WAF badges and has an
     **Enable/Disable** action; the edit modal has a **Proxy host enabled**
     checkbox. Disabled hosts are not routed (requests fall back to the default
     route). Let's Encrypt reuses a matching ACME certificate or requests one
     for the host domains on save; Manual can select an uploaded certificate or
     paste a new PEM certificate/key inline.
   - **SSL Certificates** — upload PEM certificate/key, request Let's Encrypt
     (HTTP-01), see status/expiry/last error, delete (blocked while in use).
   - **Logs** — live request logs with action filters (`allow`, `block`,
     `monitor`, `challenge`, `honeypot`) plus IP/host/reason/status filters and
     full-text search (request ID, IP, host, path, reason, rule); attack
     analytics panel (60-minute traffic chart, top attacker IPs, top triggered
     rules, top blocked paths, reason breakdown); CSV/JSON export; quick row
     actions to block/allow an IP or exclude a path from body inspection;
     pagination and clear.
   - **Load Balancing** — dedicated page listing every host's upstream pools
     (default + path routes), **smooth weighted round-robin**/failover endpoints
     with live health badges and weight labels, primary weight + additional
     `host:port@weight` editing, and per-host pool timeout editing.
   - **Health Checks** — dedicated page showing live endpoint health and
     per-host interval/TCP-or-HTTP probe configuration.
   - **Connection Pooling** — dedicated page for Pingora's built-in upstream
     connection reuse settings (pool idle timeout, TCP keepalive idle/interval/
     count); values apply globally to upstream peers.
   - **Rate Limiting** — dedicated page for fast per-client-IP and per-path
     (client IP + host + path) GCRA limits, separate from WAF/settings.
   - **Honeypot** — dedicated page for honeypot routing, trap paths,
     auto-blacklist/TTL, target selection (external decoy or built-in decoy
     server), live start/stop/listen controls for the embedded decoy, and a
     status panel with running/error state, hit count and last-hit time.
   - **Settings** — anomaly threshold, CIDR
     allowlist/blocklist/trusted proxies, periodic **IP feeds** (Spamhaus DROP
     or plain IP/CIDR lists with refresh interval, status, manual refresh and
     allowlist override), rule mode/builtin categories/body
     inspection, WAF custom rules, request header cleanup,
     response protection (5xx hiding + body leak masking/monitoring), ACME
     account settings (email/directory URL), GeoIP
     country rules, JS challenge policy, response security headers, alerting,
     and optional **Syslog** forwarding (host/port, UDP/TCP/TLS, RFC5424 or raw
     JSON, facility, app name, application/request log toggles), plus **ICAP**
     client settings (server host/port, REQMOD/RESPMOD paths and toggles,
     timeout, max body, fail-open).

Language: the admin UI supports Türkçe / English / Deutsch via the selector on
the login screen and masthead (`localStorage` key `rwaf.lang`; initial language
follows the browser locale). Proxy host records carry an `enabled` field
(default `true` for compatibility) which controls route table membership.

Admin API authentication: `rwaf_session` cookie (`HttpOnly`, `SameSite=Strict`),
CSRF header `X-CSRF-Token` on mutations, per-IP login rate limit (5/min), and a
256-byte password cap. Private keys and ACME account credentials are never
returned by the API or written to logs.

## Configuration

Bootstrap config (`config.json` in the working directory, or `RWAF_CONFIG`
environment variable):

```json
{
  "http_listen": "0.0.0.0:80",
  "https": { "listen": "0.0.0.0:443" },
  "web": { "listen": "0.0.0.0:9001" },
  "admin": { "listen": "0.0.0.0:9090" },
  "storage": { "backend": "json", "path": "data/state.json" },
  "geoip": null,
  "logs": null,
  "icap": null
}
```

- `http_listen` / `https.listen` — public edge listeners (at least one required).
  `https` uses the dynamic SNI resolver; there are no static cert/key paths.
- `icap.listen` — optional bind address for the built-in ICAP server
  (e.g. `127.0.0.1:1344`); `null`/omitted disables the listener. ICAP client
  settings are managed live in **Settings → ICAP**.
- `web.listen` — bind address for the embedded Axum default server (e.g.
  `0.0.0.0:9001` to expose it on all interfaces, or `127.0.0.1:9001` for local only).
- `admin.listen` — separate admin listener (login + CSRF protected). Binding
  `0.0.0.0` exposes the admin UI/API on the network in plain HTTP; restrict it
  with a firewall and put a TLS proxy/SSH tunnel in front for remote access.
- `storage.backend` — `json` or `redb`; `storage.path` — persisted `AppState`.
  Switching backends does **not** migrate state; each backend starts from its own file.
- **ACME settings are managed in Admin → Settings → Let's Encrypt / ACME**
  (`email` + optional `directory_url` persisted in state, live-applied; empty
  email disables ACME). A legacy `acme: { email, directory_url? }` block in
  `config.json` is still accepted for backward compatibility and is imported
  into persisted state only when the state has no ACME block yet; after that,
  Settings owns it. ACME HTTP-01 requires `http_listen` on port 80 reachable
  from the internet.
- WAF/rate-limit settings live in persisted state and are edited in the admin
  Settings screen; defaults on first run: `100 rps`, burst `200`, threshold `5`,
  empty blocklist/rules (builtin rules).

Config parsing uses `serde(deny_unknown_fields)`; keep `config.example.json` in
sync with any config schema change (see `AGENTS.md`).

## Certificates and HTTPS

- **ACME account settings:** configure the ACME account email and optional
  directory URL in **Settings → Let's Encrypt / ACME**. Email is required for
  HTTP-01 issuance/renewal; leaving it empty disables ACME. Directory URL
  defaults to Let's Encrypt production when empty (set the staging directory
  URL for testing). Changes are persisted in state and applied live without
  restart; renewal loop and issuance read the current state configuration.
- **Custom PEM upload:** certificate chain + private key are validated (PEM parse,
  certificate/key match via `keys_match`, expiry in the future, submitted domains
  covered by DNS SANs), then stored in state (file mode `0600` on Unix, restricted
  ACL on Windows install).
- **Proxy host SSL selection:** the proxy host form has an **Enable SSL
  certificate** option with a certificate source:
  - **Let's Encrypt (ACME):** reuses an existing active/pending ACME
    certificate covering the host domains, or creates a pending record and
    requests HTTP-01 issuance for those domains on save.
  - **Manual SSL certificate:** select an already-uploaded manual certificate
    or upload a new certificate/key pair inline for the host domains.
  Changing or removing the certificate source updates `certificate_id` on the
  host; old certificates replaced by the new source are deleted when they are
  not shared with another host.
- **Let's Encrypt HTTP-01:** `POST /api/certificates/acme` from the UI creates a
  pending record, serves `/.well-known/acme-challenge/<token>` through Pingora
  before WAF/rate limiting, finalizes via `instant-acme` + `rcgen` CSR, and stores
  the issued certificate. Active ACME certificates renew automatically within a
  30-day window (loop runs 12h after a 60s initial delay); failed renewals keep
  the existing certificate active and record `last_error`.
- **HTTPS requires a matching active certificate for the SNI name.** Adding the
  `https` listener without any certificate makes handshakes fail closed
  (unknown SNI returns no certificate).
- Host `certificate_id` must reference a certificate whose domains cover the
  host's domains (validated on save). SNI selection itself is domain-keyed from
  active certificates; `certificate_id` is used for consistency checks and
  delete-in-use protection.
- DNS-01 (wildcard certificates) is not implemented yet.

## Backend routing, honeypot and header hygiene

- **Path-based routing:** each proxy host can define `path_routes` with
  `path_prefix` (normalized, unique), `scheme`, `upstream_host`,
  `upstream_port`, optional `extra_upstreams`, connect/read/write timeouts, and
  optional `upstream_tls`. Longest matching prefix on a segment boundary wins
  (`/api/v2` over `/api`; `/apiv2` does not match `/api`); unmatched paths use
  the host's default upstream pool.
- **Upstream pools & failover:** default and path pools select endpoints with
  **smooth weighted round-robin** (`upstream_weight` for the primary target,
  `weight` for each `extra_upstreams` entry; default `1`, range `1–1000`),
  prefer healthy endpoints, and retry the next untried endpoint on connect
  failure (`fail_to_connect`). Pingora's upstream connection pooling is
  always active and can be tuned globally via **Connection Pooling**
  (`connection_pool` idle timeout and TCP keepalive settings). Live pool/health
  status is exposed at `GET /api/routing/status`. Background health probes run
  (`health_check_interval_secs`, default 10s when multiple upstreams exist).
  Optional per-host `health_check_http` (`path` for example `/healthz`,
  optional `expected_status` default 200–399, optional `host` header) sends an
  HTTP `GET` probe over HTTP or HTTPS (verified roots, custom CA, or mTLS);
  when it is absent the existing TCP connect probe is used.
- **Backend TLS / mTLS / SNI:** `upstream_tls` supports `sni` override,
  `ca_pem` custom CA verification, `client_cert_pem` + `client_key_pem`
  mTLS, and an explicit **`insecure_skip_verify`** option (default `false`,
  exposed in the host and path-route TLS editors with a warning) that disables
  backend certificate/hostname verification for that host/pool (also used by
  its HTTPS health probes). Prefer `ca_pem` when possible. Private keys are
  validated/compiled before save, never returned by the API (`has_client_key`),
  and preserved on update when the key input is left empty.
- **Upstream protocol support:** HTTP/1.1 is the default. Enable
  `upstream_http2` on a host or path route to force strict HTTP/2 upstream
  connections (ALPN `h2` over TLS, h2c prior knowledge for cleartext gRPC).
  HTTP/1.1 WebSocket upgrades (`Upgrade: websocket`) pass through the proxy to
  the upstream; WAF body inspection does not inspect WebSocket frames after the
  `101` upgrade.
- **Honeypot routing:** with `settings.honeypot.enabled`, WAF-blocked requests
  (or requests reaching `score_threshold` when set) are silently forwarded to the
  configured decoy upstream instead of returning `403`; the backend receives
  `X-Rwaf-Honeypot: 1` and logs record `action: "honeypot"`. `trap_paths`
  (default `/.env`, `/wp-login.php`, `/.git/config`, `/xmlrpc.php`) route
  matching paths with reason `honeypot_trap`. Optional `auto_blacklist` adds a
  triggering client IP to an in-memory ban for `blacklist_ttl_secs` (default
  3600, `null` = until restart); banned clients get `403` reason `honeypot_ban`
  and allowlisted IPs remain exempt. The **Honeypot** admin page also manages an
  optional built-in decoy server (`honeypot.embedded_server.enabled`,
  `honeypot.embedded_server.listen`, default `127.0.0.1:9999`); select it as the
  target with `honeypot.use_embedded` to run it without an external decoy.
  The listener starts/stops live (no restart), serves only a static decoy login
  page, exposes hit count/last hit/running/error state via
  `GET /api/honeypot/status`, and binds loopback by default (use `0.0.0.0` only
  behind a firewall). Large streaming
  bodies inspected after upstream selection still return `403` on a body WAF
  hit (pre-read body decisions up to the retry buffer can route to honeypot).
- **Response protection:** `settings.response_inspection` controls outbound
  response hardening. `hide_upstream_errors` replaces raw backend `5xx` bodies
  with a content-negotiated rwaf error page (status preserved, `X-Request-Id`
  included, `Cache-Control: no-store`, upstream `Server`/`X-Powered-By` and body
  headers stripped). Proxy transport failures (`fail_to_proxy`: upstream connect
  errors, timeouts and internal errors) get the same sanitized HTML/JSON page
  with `X-Request-Id` and configured security headers, logged as
  `reason: "upstream_error"`.
  `inspect_body_leaks` scans response bodies (text/HTML/JSON/XML/JS content
  types) up to `max_inspect_bytes` (default 256 KiB, max 5 MiB):
  - Detects Luhn-valid card numbers, API keys/JWTs, PEM private keys, stack
    traces and database error messages (`resp-leak-*` rules).
  - `mode: "mask"` replaces matched bytes with `*` in place (byte length
    unchanged); `mode: "monitor"` logs only.
  - Detections set log `reason: "response_leak"`, `action: "monitor"` and add
    `resp-leak-*` IDs to `matched_rules`.
  - `gzip`/`x-gzip`, `br` and `deflate` responses are stream-decoded while
    inspecting; `Content-Encoding` and stale `Content-Length` are removed and
    the client receives decoded bytes (masked or intact per mode). Unknown or
    stacked encodings are skipped and left untouched.
  - Because Pingora streams response headers before body chunks, body-leak
    handling is mask/monitor (a post-header status rewrite to 500 is not
    possible); 5xx hiding and proxy error pages happen before headers are sent.
- **Request header hygiene:** `settings.request_headers` controls outbound
  sanitization: default strip list plus custom `strip_headers`; untrusted peers
  cannot spoof `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`,
  `X-Forwarded-Host`, `Forwarded`, `True-Client-IP`, or `CF-Connecting-IP`.
  `X-Request-Id` is a per-request UUIDv4 also written to logs, responses, and
  block pages for end-to-end correlation.

## Log analytics and alerting

- **Analytics:** `GET /api/logs` returns `entries`, `stats`, and `analytics`
  (`by_action`, `by_reason`, top attacker IPs, top triggered rules, top blocked
  paths, top hosts, and 60 one-minute `buckets` with total/blocked counts).
  Aggregates are updated incrementally on every recorded request, restored from
  `logs.redb` on startup, and reset by **Clear logs**.
- **Filtering and export:** `GET /api/logs` supports `action`, `reason`, `ip`,
  `host`, `status`, `before_id`, `search`, and `limit` query parameters.
  `GET /api/logs/export?format=csv|json` downloads up to 10,000 filtered entries
  as an attachment (CSV includes id, timestamp, request_id, client_ip, country,
  method, host, path, status, action, reason, risk_score, matched_rules,
  latency_ms).
- **Alert settings (`settings.alerting`):** disabled by default. Configure one
  or both channels:
  - `webhook_url` — HTTP(S) endpoint that receives JSON payloads:
    `{source, version, event, timestamp_unix, message, details}` with an
    `X-Rwaf-Event` header.
  - `telegram_bot_token` + `telegram_chat_id` — Telegram Bot API `sendMessage`.
  - Rules: `window_secs` + `block_threshold` (block burst over a sliding window,
    default 60s / 20 blocks), `watch_reasons` (immediate alert when any listed
    log reason occurs, e.g. `waf`, `blacklist`, `response_leak`, `upstream_5xx`),
    and `alert_new_ip` (first blocked request from a new IP). `cooldown_secs`
    suppresses repeat alerts.
  - Delivery runs asynchronously off the request path; failures are recorded in
    alert history and technical logs without exposing webhook URLs or bot
    tokens. `GET /api/alerts/history` lists the latest 50 attempts and
    `POST /api/alerts/test` (auth + CSRF) sends a test alert through the
    configured channels. Settings → Alerting shows recent alerts and a test
    button.
- **Dashboard:** shows total, blocked, and monitored request cards plus the
  latest five blocked requests under **Recent attacks**.

## Live state reload

- The persisted state file (`storage.path`, JSON or redb) is polled every 2
  seconds for external changes. A changed file is loaded, validated and the
  derived routes, certificates, WAF engine, traffic guard, GeoIP and challenge
  settings are swapped in atomically through `Runtime::reload_from_store()`
  without restarting. Admin API writes that match the live state do not trigger
  a rebuild.
- On Unix, sending `SIGHUP` (`kill -HUP <pid>`) to the rwaf process triggers an
  immediate reload of the persisted state file.
- Invalid or unreadable state files are logged and the current live
  configuration is preserved. `config.json` is bootstrap-only and is not
  reloaded at runtime (listener changes still require a restart).

## Version and self-update

- `rwaf --version` (also `-V` and `version`) prints `rwaf <version>` from the
  package version; the admin masthead shows `rwaf v<version>` and the dashboard
  displays the current version.
- Dashboard **Software update** card (shown directly under the overview stats)
  automatically calls `GET /api/update/status` (GitHub latest release; current
  vs latest version, platform asset) when the dashboard opens and shows the
  **Update to vX.Y.Z** button when a newer release exists; **Check for updates**
  can rerun it manually. **Update** calls `POST /api/update` (auth + CSRF), downloads the
  matching archive (`tar.gz` for Linux, `zip` for Windows), extracts only the
  binary with size caps, and atomically replaces it (Unix temp file + rename;
  Windows move-aside + replace).
- **Automatic restart for managed services:** when the installer-managed service
  runs with `RWAF_MANAGED=1` (systemd unit has `Restart=always`; OpenRC unit uses
  `supervisor="supervise-daemon"`), a successful update sets
  `restarting: true`, triggers a graceful Pingora shutdown/process exit, and the
  supervisor immediately starts the replaced binary. The admin UI waits for the
  restarted process (session resets) and reloads automatically. Non-managed runs
  (manual/dev) and Windows scheduled tasks keep `restarting: false` and show the
  manual restart instruction (`Restart-ScheduledTask rwaf` on Windows).
- `RWAF_UPDATE_API_URL` overrides the latest-release API URL (for a local mirror
  or testing); default is the GitHub releases API.
- Installed layouts: systemd and OpenRC installs put the real binary at
  `/usr/local/lib/rwaf/rwaf` owned by the `rwaf` user (so self-update can replace
  it) with `/usr/local/bin/rwaf` as a symlink; Windows runs under SYSTEM so it
  can update `%ProgramFiles%\rwaf\rwaf.exe`.
- CLI installers can also update: `sudo install.sh --update` (or
  `sudo ./install.sh --update --version vX.Y.Z`) and
  `.\install.ps1 -Update` — config and state are preserved and the
  service/task is restarted.

## Security notes

- The admin listener is separate from the edge; it is not reachable through the
  proxy route table. The example config binds it to `0.0.0.0:9090` in plain HTTP
  (login + CSRF protected) — restrict it with a firewall and use a TLS proxy or
  SSH tunnel for remote administration, or bind `127.0.0.1:9090` to keep it local.
- No default admin credentials; first-run setup creates the account.
- Session cookies: `HttpOnly; SameSite=Strict`; CSRF token required on mutating
  API calls; login rate-limited per IP.
- State files contain certificate private keys and ACME account credentials:
  `0600` on Unix; Windows installer restricts the data directory ACL to
  SYSTEM/Administrators.
- WAF/rate-limit pipeline runs before upstream forwarding; ACME challenge,
  blocklist, rate-limit, normalization, rules, and structured block logs are
  described in `AGENTS.md` and `docs/design/2026-12-29-admin-ui-proxy-hosts.md`.
- Ports below 1024 on Linux require `CAP_NET_BIND_SERVICE` (`setcap`, systemd
  `AmbientCapabilities`, OpenRC `capabilities="^cap_net_bind_service"`, or root).
  On Windows use an elevated shell/firewall rule
  if needed; low ports are not privileged on Windows.

## Install scripts

### Linux — `install.sh`

```bash
curl -fsSL https://raw.githubusercontent.com/beyhano/rwaf/main/install.sh | sh
sh ./install.sh                     # latest release, OpenRC/systemd service (auto-sudo)
sh ./install.sh --version v0.14.1    # pin a release
sh ./install.sh --update            # update binary, keep config/state, restart service
sh ./install.sh --no-systemd        # no user/service (custom dirs allowed)
./install.sh --help
```

Service management:

```bash
# systemd
systemctl status rwaf
journalctl -u rwaf -f
sudo systemctl restart rwaf   # after editing /etc/rwaf/config.json

# OpenRC (Alpine)
rc-service rwaf status
tail -f /var/log/rwaf/rwaf.log
sudo rc-service rwaf restart
rc-update show default | grep rwaf
```

Uninstall: `sudo systemctl disable --now rwaf && sudo rm -f /etc/systemd/system/rwaf.service /usr/local/bin/rwaf /usr/local/lib/rwaf/rwaf` (OpenRC: `sudo rc-service rwaf stop && sudo rc-update del rwaf default && sudo rm -f /etc/init.d/rwaf /usr/local/bin/rwaf /usr/local/lib/rwaf/rwaf`); remove `/etc/rwaf` and `/var/lib/rwaf` only if you want to delete config/admin/settings/certs.

### Windows — `install.ps1`

```powershell
.\install.ps1              # install x64 release, data in ProgramData, startup task
.\install.ps1 -Version v0.14.1
.\install.ps1 -Update      # update binary, keep config/state, restart task
.\install.ps1 -NoTask      # install files only; run C:\ProgramData\rwaf\run-rwaf.cmd
```

Task management: `schtasks /Query /TN rwaf`, `schtasks /End /TN rwaf`,
`schtasks /Run /TN rwaf`. Uninstall: `schtasks /Delete /TN rwaf /F`, remove
`%ProgramFiles%\rwaf` and `%ProgramData%\rwaf`.

Firewall (Windows, elevated):
`New-NetFirewallRule -DisplayName "rwaf HTTP/HTTPS" -Direction Inbound -Protocol TCP -LocalPort 80,443 -Action Allow`.

## Development

- Gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test` (320 tests), plus `node --check admin-ui/i18n.js` and
  `node --check admin-ui/app.js` for the embedded JS.
- Run locally: `cargo run` or `./dev.sh`; admin at `http://127.0.0.1:9090`.
- Embedded frontend: edit `admin-ui/{index.html,i18n.js,app.js,styles.css}` and rebuild;
  `include_str!` embeds them into the binary.
- Dependencies are added only via `cargo add`; `Cargo.toml` is not hand-edited.
- `AGENTS.md` holds the project rules for AI agents (including mandatory memo MCP
  usage and config.example sync). Design/plan docs live under `docs/`.
- `dev.sh` is for source checkouts (it runs `cargo build`); release archives run
  `./rwaf` directly.

## CI / Release

- `.github/workflows/ci.yml`: format, clippy, tests, and admin JS syntax check on
  pushes to `main` and PRs.
- `.github/workflows/release.yml`: builds release binaries with `cross` for
  glibc Linux targets (`x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu` — Raspberry Pi 64-bit,
  `armv7-unknown-linux-gnueabihf` — Raspberry Pi 32-bit), musl/Alpine static
  targets (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`), and native `x86_64-pc-windows-msvc`;
  uploads artifacts on every push and publishes archives as GitHub Release assets
  when a `v*` tag is pushed.
- `.github/workflows/cargo-update.yml`: weekly + manual `cargo update`, verifies
  fmt/clippy/tests, and opens a PR with the updated `Cargo.lock`.
- Create a release: `git tag v0.14.1 && git push origin v0.14.1`.

## Troubleshooting

- **`config load failed ... No such file`** — copy `config.example.json` to
  `config.json` or set `RWAF_CONFIG`.
- **Port in use / permission denied** — Linux: free the port or use
  `CAP_NET_BIND_SERVICE`; `ss -ltnp 'sport = :80'` to find the holder. Windows:
  `netstat -ano | findstr :80`, check IIS/excluded ranges/firewall.
- **Admin panel unreachable** — admin listens on `admin.listen` (default
  `127.0.0.1:9090`), not on the edge port; it is intentionally not routed through
  Pingora.
- **HTTPS handshake fails** — the SNI name has no active certificate covering it,
  or the certificate/domain mismatch was rejected; upload/issue a matching cert
  first. Unknown tokens on `/.well-known/acme-challenge/` return 404 locally.
- **ACME request 400** — ACME email is missing in **Settings → Let's Encrypt /
  ACME**, `http_listen` is not configured (HTTP-01 needs port 80), or domains
  are invalid/duplicated.
- **Rate limit blocks your IP** — change `blacklist_ips`/rate settings in the UI
  (or wait for the GCRA window); admin listener is separate and unaffected.
- **Graceful shutdown on Ctrl+C/SIGTERM** — Pingora stops accepting new
  connections, waits up to a 5s grace period plus a 5s shutdown timeout, then
  exits; service restarts (`systemctl`/`rc-service`) are bounded by
  `TimeoutStopSec=15` / `retry="TERM/15/KILL/5"` respectively.

## License

Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE)
and [`NOTICE`](NOTICE).

Copyright 2026 Beyhan Oğur.

## Architecture and docs

- `AGENTS.md` — rules, architecture, module map, CI details, memo MCP protocol.
- `docs/design/2026-12-29-admin-ui-proxy-hosts.md` — approved design and decision log.
- `docs/plans/2026-12-29-admin-ui-proxy-hosts.md` — implementation plan.
- Source modules: `src/{main,lib,config,state,store,certs,routes,challenges,runtime,admin,acme,proxy,waf,ratelimit,normalize,web}.rs`,
  embedded UI under `admin-ui/`.

## Known non-goals (current phase)

Request body inspection, GeoIP, DNS-01/wildcard automation, TCP/UDP streams,
access lists, redirect/404-only hosts, multi-user roles, audit log, dashboard
statistics beyond counts/expiring certificates, periodic rate-limiter state
eviction, and wildcard domain routing. See `AGENTS.md` for the maintained list.
