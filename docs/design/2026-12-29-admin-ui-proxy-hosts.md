# rwaf Admin UI & Dynamic Proxy Hosts — Design

Date: 2026-12-29
Status: Approved (user confirmed approach, architecture, error/security/testing sections)

## Understanding summary

- rwaf becomes an Nginx Proxy Manager / Caddy-like managed edge proxy + WAF in a
  single binary/process (no nginx, caddy, or external reverse proxy).
- A separate admin listener with single-admin login and an embedded SPA lets the
  user manage proxy hosts and settings.
- MVP: Proxy Hosts CRUD (domain → upstream, TLS certificate selection, WAF toggle),
  WAF/rate-limit/blacklist/rules settings UI, custom PEM certificate upload, and
  Caddy-style automatic Let's Encrypt HTTP-01 issuance + renewal.
- Persistence supports both JSON and redb backends, selectable in config.
- Dynamic routing: `ArcSwap<RouteTable>` for host → upstream; custom rustls SNI
  certificate resolver over `ArcSwap<CertStore>`.
- Later phases (not MVP): DNS-01 (generic hook, then optional Cloudflare), streams,
  access lists, redirection/404 hosts, user roles, audit log, dashboard stats,
  request body inspection, GeoIP.
- Hard constraints remain: pure Rust (`cargo add` only, no openssl-sys/libpcre/C
  crypto), zero `unsafe`, no production `unwrap`/`expect`, English artifacts,
  conventional commits, `config.example.json` sync rule, memo MCP mandatory.

## Assumptions

- v1 domain matching is exact, case-insensitive hostname match (Host header port
  stripped; SNI name). Wildcard `*.example.com` matching is deferred.
- Single admin account created through a first-run setup screen; password stored
  as an Argon2 hash in state. No default password, no CLI hash helper needed.
- Admin listener is plain HTTP by default on a loopback address; remote exposure
  requires TLS/SSH tunnel or a front proxy (documented). Login + session + CSRF apply.
- ACME uses Let's Encrypt production directory by default; `acme.email` is required
  to enable automatic issuance. HTTP-01 needs a reachable `http_listen` on port 80.
- Storage files are local paths with restrictive permissions (0600 where possible).
- Scale: hundreds of proxy hosts, low admin traffic.

## Decision log

| # | Decision | Alternatives considered | Why |
| --- | --- | --- | --- |
| 1 | Pingora-native dynamic edge + embedded Axum admin (single binary) | Generate nginx/caddy config + reload; admin edits config.json + restart | Honors "no nginx/caddy"; keeps existing WAF pipeline; live updates. |
| 2 | Separate admin listener + login | `/admin` on main Axum; loopback-only no-login; 0.0.0.0 without login | Matches NPM; protects admin surface; no sharing with user web routes. |
| 3 | Both JSON and redb storage backends selectable via `storage.backend` | JSON only; SQLite (NPM) | User asked both; SQLite violates pure-Rust/no-C rule. |
| 4 | SSL: custom PEM upload + Let's Encrypt HTTP-01 + DNS-01 (incremental) | Upload-only; HTTP-01 only | User wants all three; working core first; DNS-01 added incrementally via generic hook / Cloudflare. |
| 5 | First-run admin setup screen storing Argon2 hash in state | Default admin/changeme; password hash in config | No default credentials; no config secrets; self-contained. |
| 6 | Split bootstrap config vs persisted AppState | Keep everything in config.json | UI-editable state needs persistence; listeners/storage are bootstrap-only. |
| 7 | Dynamic SNI cert resolver (`ResolvesServerCert`) over `ArcSwap<CertStore>` | Static cert paths + reload | Per-host certs for proxy hosts and ACME; no restart. |
| 8 | Pure-Rust ACME: `instant-acme` (`ring` features) + `rcgen`; HTTP-01 served by Pingora before WAF; background renewal | certbot subprocess; `aws-lc` defaults | No external certbot; avoids aws-lc C crypto; stays pure Rust. |
| 9 | Persist AppState as a snapshot document (JSON file atomic temp+rename; redb key/value snapshot) | Per-record tables | Small scale; simple atomicity; both backends behind one trait. |
| 10 | Embedded plain HTML/CSS/JS SPA (no npm build) with included static assets | React/Vite build pipeline | Single binary, no Node toolchain, fast delivery. |
| 11 | Live apply: persist → swap snapshot → update RouteTable/CertStore/WafEngine/TrafficGuard | Restart required | NPM-like UX; existing ArcSwap/reload design already supports it. |

## Final design

### Config schema (bootstrap only)

```json
{
  "http_listen": "0.0.0.0:80",
  "https": { "listen": "0.0.0.0:443" },
  "web": { "listen": "127.0.0.1:9001" },
  "admin": { "listen": "127.0.0.1:9090" },
  "storage": { "backend": "json", "path": "data/state.json" },
  "acme": { "email": "admin@example.com", "directory_url": "https://acme-v02.api.letsencrypt.org/directory" }
}
```

- `https.listen` uses the dynamic SNI cert resolver (no static cert files required);
  handshakes fail closed for SNI names without a matching cert.
- WAF/rate-limit settings move to persisted state; config only seeds defaults on
  first run (`rate_limit: 100 rps / burst 200`, `threshold: 5`, `blacklist: []`,
  `rules: []` → builtin rules).
- `storage.backend` is `json` or `redb`; `acme` is optional (`email` required when
  present; `directory_url` defaults to Let's Encrypt production).
- `serde(deny_unknown_fields)` on all config structs; validation: at least one
  public listener, loopback `web.listen`, non-empty admin listen.

### Persisted state (AppState, snapshot behind ArcSwap)

- `admin: Option<AdminAccount { username, password_hash }>` (Argon2 PHC string)
- `hosts: Vec<ProxyHost { id, domains, scheme (http|https), upstream_host, upstream_port,
  certificate_id: Option<String>, waf_enabled: bool }>`
- `certificates: Vec<CertificateRecord { id, domains, cert_pem, key_pem, source:
  custom|acme, not_after_unix: Option<i64>, status: active|pending|error,
  last_error: Option<String> }>`
- `settings: WafSettings { rate_limit { requests_per_second, burst_size }, blacklist_ips,
  threshold, rules: Vec<RuleConfig-like { id, category, kind, pattern, score }> }`
- `acme_account: Option<String>` (serialized account credentials; server-only, never
  returned by API)
- Validation: non-empty unique host ids/domains, valid upstream host/port, certificate
  references exist, valid settings (positive rate/burst/threshold, rule checks,
  unique rule ids), admin hash format sanity.

### Components / modules

- `src/state.rs` — AppState types, defaults, validation; snapshot helpers.
- `src/store.rs` — `StateStore` trait; `JsonStore` (atomic temp+rename, file perms);
  `RedbStore` (`redb` table, JSON snapshot value); backend selection from config.
- `src/certs.rs` — PEM parsing (`rustls-pemfile`, `x509-parser`), CertifiedKey build,
  `CertStore` (domain → cert id/key), `DynamicCertResolver` implementing
  `rustls::server::ResolvesServerCert`, expiry helpers.
- `src/routes.rs` — `RouteTable` derived from hosts; host lookup (strip port,
  lowercase); default route = embedded web.
- `src/admin.rs` — admin Axum listener/router: setup/login/logout session auth,
  CSRF token, login rate-limit, JSON API, embedded SPA assets (`admin-ui/`), state
  mutation pipeline: validate → persist → swap AppState snapshot → apply live.
- `src/acme.rs` — ACME account (create/restore), HTTP-01 order flow via shared
  `AcmeChallenges` map, certificate record status updates, background renewal task
  (daily check, renew within 30 days), retry/backoff, last_error reporting.
- `src/proxy.rs` — host lookup in request_filter (per-host WAF toggle), ACME
  challenge path interception before WAF/rate-limit, upstream_peer from RouteTable
  (http/https upstream + SNI), default embedded web fallback, existing logs/headers.
- `src/ratelimit.rs` — dynamic guard wrapper (`ArcSwap<TrafficGuard>` or inner
  settings swap) for live rate-limit/blacklist updates.
- `src/waf.rs` — settings → RuleSpec mapping + reload (builtin fallback when rules
  empty) for live WAF updates.
- `src/config.rs` — new bootstrap schema and validation.
- `src/main.rs` — load config/store, build components, start web, admin, ACME
  manager, Pingora listeners (HTTP + HTTPS with SNI resolver).
- `admin-ui/{index.html,app.js,styles.css}` — embedded SPA screens: Setup/Login,
  Dashboard, Proxy Hosts, SSL Certificates, Settings.

### Admin API (all JSON under `/api`)

- `GET /api/setup/status` → `{ "needs_setup": bool }`
- `POST /api/setup` `{ username, password }` (only if no admin) → creates admin; logs in
- `POST /api/login` `{ username, password }` → sets session cookie; returns CSRF token
- `POST /api/logout`; `GET /api/session` → current user + CSRF token
- `GET /api/status` → counts/overview
- `GET /api/hosts`, `POST /api/hosts`, `PUT /api/hosts/:id`, `DELETE /api/hosts/:id`
- `GET /api/certificates` (metadata only, never key_pem), `POST /api/certificates/upload`
  `{ domains, cert_pem, key_pem }`, `POST /api/certificates/acme` `{ domains }`
  (spawns issuance, returns pending record), `DELETE /api/certificates/:id`
- `GET /api/settings`, `PUT /api/settings`
- Auth: `HttpOnly`, `SameSite=Strict` session cookie; mutating requests require
  `X-CSRF-Token` matching session; login attempts rate-limited per IP.
- Errors: `{ "error": "..." }` with proper 4xx/5xx; no secrets in responses/logs.

### Request pipeline (runtime)

1. TLS: SNI resolver picks cert from `ArcSwap<CertStore>` (fail closed if none).
2. HTTP listener: ACME HTTP-01 path `/.well-known/acme-challenge/<token>` answered
   directly from `AcmeChallenges` before WAF/rate-limit.
3. IP blacklist + rate limit (dynamic guard) → 403/429.
4. Host lookup from Host header → per-host `waf_enabled` (default path uses global WAF);
   WAF inspect with live settings → block 403 with structured JSON log.
5. Upstream: matched host route → `HttpPeer` (scheme http/https; HTTPS upstream SNI =
   upstream host); no match → embedded Axum `web.listen`.
6. Existing `X-Request-Id` headers and structured logs preserved.

### Error handling and security

- Startup: missing/corrupt config or state → structured error log + clean exit (no panic).
- Persistence: JSON atomic temp+rename; redb transaction; file permissions 0600.
- Admin: Argon2 hash, session cookie HttpOnly/SameSite=Strict, CSRF header on mutations,
  login rate-limit, no default password, secret redaction in logs/API responses.
- ACME: failures logged + stored in cert `status`/`last_error`; exponential backoff;
  failed renewal leaves existing cert intact; account credentials never returned by API.
- Unknown Host → default embedded web route; unknown TLS SNI → handshake fails closed.
- Admin listener separate from edge; cannot be reached through the proxy route table.

### Testing strategy

- Unit: state validation/defaults; JSON + redb store roundtrip/atomicity/permissions;
  route matching; PEM parsing/expiry/CertStore resolver selection; dynamic WAF/guard
  reload; admin auth/session/CSRF; ACME challenge map/status transitions.
- Integration smoke (real binary): setup admin via API → login → create proxy host to
  a local test upstream → `curl -H "Host: ..."` routed; upload self-signed cert →
  HTTPS SNI works; update WAF settings live (threshold/blacklist) without restart;
  ACME HTTP-01 challenge path served (stub); disable/enable WAF per host.
- Gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`;
  existing 48 tests must keep passing.
