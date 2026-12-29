# rwaf Admin UI & Dynamic Proxy Hosts Implementation Plan

> Execute task-by-task; every task must leave `cargo fmt --check`,
> `cargo clippy --all-targets -- -D warnings`, and `cargo test` green.

**Goal:** Turn rwaf into a managed edge proxy + WAF (NPM/Caddy-like) in one binary:
admin UI (login + SPA), dynamic proxy hosts, dynamic SNI certificates (custom PEM +
automatic Let's Encrypt HTTP-01/renewal), live-editable WAF/rate-limit settings,
selectable JSON/redb persistence.

**Design:** `docs/design/2026-12-29-admin-ui-proxy-hosts.md` (approved).
**Rules:** `AGENTS.md` (hard constraints, memo MCP mandatory, config.example sync rule).

---

## Task 1 — Dependencies via `cargo add`

Run only these commands (no manual `Cargo.toml` edits):

```bash
cargo add argon2
cargo add getrandom
cargo add redb
cargo add x509-parser
cargo add rustls-pemfile
cargo add rustls --no-default-features --features ring,logging,std,tls12
cargo add rcgen
cargo add instant-acme --no-default-features --features hyper-rustls,ring
cargo add --dev tower --features util
```

Verify: `cargo build` passes; `cargo tree -e normal | grep -iE "aws-lc|openssl-sys|libpcre|pcre"` shows no forbidden crypto/pcre crates (`ring` is expected, matching existing Pingora rustls). Commit `chore: add admin, storage, tls and acme dependencies via cargo add`.

---

## Task 2 — Config bootstrap schema + AppState model + stores

**Files:** `src/config.rs`, `src/state.rs` (new), `src/store.rs` (new), `src/lib.rs`, `config.example.json`, local `config.json` (untracked), `src/main.rs` temporary adaptation.

`Config` (bootstrap, `deny_unknown_fields`):
- `http_listen: Option<SocketAddr>`
- `https: Option<HttpsConfig { listen: SocketAddr }>` (no static cert/key; dynamic resolver)
- `web: WebConfig { listen: SocketAddr }` (loopback required)
- `admin: AdminConfig { listen: SocketAddr }`
- `storage: StorageConfig { backend: StorageBackend { Json, Redb }, path: PathBuf }`
- `acme: Option<AcmeConfig { email: String, directory_url: Option<String> }>`
- Validation: at least one public listener (http_listen or https); web loopback; admin listen required; storage path non-empty; acme email non-empty if set.
- Remove `rate_limit`, `blacklist_ips`, `threshold`, `rules` from config (they move to persisted state defaults).

`AppState` (`src/state.rs`):
- `admin: Option<AdminAccount { username, password_hash }>`
- `hosts: Vec<ProxyHost { id, domains: Vec<String>, scheme: UpstreamScheme (Http|Https),
  upstream_host: String, upstream_port: u16, certificate_id: Option<String>, waf_enabled: bool }>`
- `certificates: Vec<CertificateRecord { id, domains: Vec<String>, cert_pem, key_pem,
  source: CertSource (Custom|Acme), not_after_unix: Option<i64>, status: CertStatus
  (Active|Pending|Error), last_error: Option<String> }>`
- `settings: WafSettings { rate_limit: RateLimitSettings { requests_per_second, burst_size: Option<u32> }, blacklist_ips: Vec<IpAddr>, threshold: u32, rules: Vec<RuleConfig> }` (reuse/define serde rule type matching waf RuleSpec)
- `acme_account: Option<String>`
- Default state: empty hosts/certs, `admin: None`, settings `{rps:100, burst:Some(200), threshold:5, blacklist:[], rules:[]}`.
- Validation: host id/domains unique & non-empty (lowercase hostname format; strip invalid), upstream host non-empty, port > 0; certificate_id exists when set; cert id unique; settings valid (rate>0, burst>0 if set, threshold>0, rules id/category/pattern non-empty, score>0, unique ids); admin username/hash non-empty when set. Domains normalized lowercase.
- `AppState::validate() -> Result<(), StateError>` with Display/Error.

`StateStore` (`src/store.rs`):
- `trait StateStore: Send + Sync { fn load(&self) -> Result<Option<AppState>, StoreError>; fn save(&self, state: &AppState) -> Result<(), StoreError>; }`
- `JsonStore::open(path)`: missing file → Ok(None); parse error → StoreError; save = atomic write temp file in same dir + rename + unix 0600 perms; creates parent dir.
- `RedbStore::open(path)`: redb table `TableDefinition<&str, &[u8]>` key `"snapshot"`; missing key → Ok(None); save = write transaction insert serde_json bytes; unix 0600 perms on db file if possible.
- `open_store(config)` picks backend.
- Tests: defaults, validation failures, JSON roundtrip + missing file + corrupt file, redb roundtrip (temp dir), permissions/atomicity behavior, both backends return same state.

**Commit** `feat: add bootstrap config, app state model and json/redb stores`.

---

## Task 3 — Certificates & SNI resolver

**Files:** `src/certs.rs` (new), `src/lib.rs`.

- PEM parsers: `parse_cert_chain(cert_pem) -> Result<Vec<CertificateDer>, CertsError>`, `parse_private_key(key_pem) -> Result<PrivateKeyDer, CertsError>`, cert expiry parse via `x509-parser` (`not_after_unix`).
- `build_certified_key(cert_pem, key_pem) -> Result<Arc<CertifiedKey>, CertsError>` using `rustls::crypto::ring::sign::any_supported_type` and `rustls::sign::CertifiedKey::new` (rustls 0.23 API; match pingora-rustls ring features).
- `CertStore`: maps lowercase domain names (from cert `domains`) to `Arc<CertifiedKey>`; only `Active` certs (or any with valid material); `get(domain)` exact match; `from_state(&AppState) -> Result<CertStore, CertsError>`; records failures per cert (startup logs, skips invalid; surface via state validation?).
- `DynamicCertResolver { store: Arc<ArcSwap<CertStore>> }` implements `rustls::server::ResolvesServerCert`; `resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>>` reads `hello.server_name()`, lowercases, looks up store; fail closed None.
- `reload_cert_store(store: &ArcSwap<CertStore>, state: &AppState)` helper rebuilds from state (call on admin cert changes).
- Tests: parse self-signed PEM (rcgen generated in tests), expiry set, invalid PEM/key errors, certified key build, CertStore domain lookup + case insensitivity, resolver picks cert by SNI and returns None for unknown SNI (test via `ClientHello` if constructible; else test `CertStore::get` + a lookup helper used by resolver).

**Commit** `feat: add certificate store and dynamic rustls sni resolver`.

---

## Task 4 — Route table + dynamic proxy pipeline

**Files:** `src/routes.rs` (new), `src/proxy.rs`, `src/ratelimit.rs`, `src/waf.rs`, `src/lib.rs`.

- `RouteTable` (derived from `AppState.hosts`): `HostRoute { host_id, domains, scheme, upstream_host,
  upstream_port, certificate_id, waf_enabled }`; `lookup(host_header, sni?) -> Option<HostRoute>`:
  strip port from Host header, lowercase; exact domain match. `RouteTable::from_state(&AppState)`.
- Dynamic runtime container shared by proxy/admin:
  `RuntimeState { routes: Arc<ArcSwap<RouteTable>>, certs: Arc<ArcSwap<CertStore>>, waf: Arc<WafEngine>, guard: Arc<DynamicGuard>, challenges: Arc<AcmeChallenges>, ... }` (place in `src/runtime.rs` if cleaner; document actual layout).
- `DynamicGuard` in `ratelimit.rs`: wraps `ArcSwap<TrafficGuard>`; `check(ip)` loads current; `replace(new_guard)`; keep `TrafficGuard` API/tests.
- `WafEngine`: add `apply_settings(&self, settings)` or `reload_settings` mapping `WafSettings -> Vec<RuleSpec>` (empty rules → builtin) + threshold; tests.
- `AcmeChallenges`: simple `Arc<DashMap<String, String>>` or `ArcSwap<HashMap<String,String>>` token→key_authorization helper (`insert`, `remove`, `get`, clear); used by `src/acme.rs` and proxy. Put type in `src/proxy.rs` or `src/acme.rs` (pick one, export).
- `RequestCtx` additions: `matched_host: Option<HostRoute>` (or host id/name), `waf_enabled` bool.
- `request_filter`:
  1. ACME challenge path `/.well-known/acme-challenge/<token>` (HTTP): if token in challenges → respond 200 with key authorization text (before blacklist/rate limit/WAF); else 404 or fall through? Unknown challenge token → 404 locally (no upstream leak).
  2. Existing client IP/blacklist/rate limit dynamic guard.
  3. Host lookup via `session.req_header().headers.get("host")` (strip port, lowercase); also fall back to TLS SNI? Session API for SNI: if available use; otherwise Host header only for HTTP; document.
  4. Determine `waf_enabled`: host route present → route.waf_enabled; absent (default web route) → true.
  5. Run WAF inspect only when enabled; block 403 structured log (existing).
- `upstream_peer`: if ctx route present → `HttpPeer::new((upstream_host.as_str(), upstream_port), scheme == Https, sni)` where sni = upstream_host for https else empty; else existing embedded web `config.web.listen` plain HTTP.
- `RwafProxy::new` takes runtime/config/web listen; tests updated; unit tests for route selection + ACME intercept logic helpers (pure functions where possible).
- Existing 48 tests must pass (some config fixtures need updating).

**Commit** `feat: add host route table and dynamic proxy pipeline with acme challenge interception`.

---

## Task 5 — Admin auth, API, live state application

**Files:** `src/admin.rs` (new), maybe `src/runtime.rs`, `src/lib.rs`.

- Admin Axum router (separate listener) with:
  - static UI assets (Task 6 files; during Task 5 serve placeholders if UI files not yet created, or create minimal stubs now? Prefer Task 6 immediately follows; router can reference `include_str!("../admin-ui/index.html")` — create minimal files in Task 5 or delay static routes to Task 6. Plan: create admin-ui files in Task 6; Task 5 route handlers use `include_str!` only after files exist → do Task 5 and Task 6 together or make Task 5 router tests not include assets. Simpler: Tasks 5+6 order: Task 5 create admin.rs API without static asset routes? Then Task 6 adds static routes; fine.)
  - `GET /api/setup/status` → `{ needs_setup }`
  - `POST /api/setup` `{username,password}` only when `admin` is None → hash with Argon2 (`argon2::Argon2::default().hash_password(password.as_bytes())`), save state, create session, return CSRF token + set cookie.
  - `POST /api/login` `{username,password}` verify PHC hash with Argon2 verify; rate-limit attempts per IP (governor keyed limiter, e.g. 5/min); failure 401; success session cookie `HttpOnly; SameSite=Strict; Path=/` + CSRF token in JSON.
  - `POST /api/logout`; `GET /api/session` → `{authenticated, username, csrf_token}`.
  - Session store in memory (`DashMap<String, Session>`): random 32-byte token via `getrandom` hex; csrf token random; expiry (e.g. 24h) optional; constant-time-ish compare not critical but do equality on full token.
  - Mutating endpoints require authenticated session + `X-CSRF-Token` header matching session.csrf.
  - `GET /api/status` → `{hosts, certificates, waf_enabled_default, ...}` minimal counts + configured listeners/upstreams overview.
  - Hosts: `GET /api/hosts`, `POST /api/hosts`, `PUT /api/hosts/{id}`, `DELETE /api/hosts/{id}`; validation via AppState; auto-generate ids (uuid-like random hex) if absent; preserve existing id on update; delete host removes from state; reject deleting cert referenced by a host (or clear refs? choose reject with error).
  - Certificates: `GET /api/certificates` returns metadata only (`id, domains, source, not_after_unix, status, last_error`, NEVER cert_pem/key_pem); `POST /api/certificates/upload` `{domains, cert_pem, key_pem}` validates PEM + expiry via `certs` helpers, stores record (status Active); `POST /api/certificates/acme` `{domains}` creates pending record & spawns ACME task (Task 7 provides function; if acme not configured return 400); `DELETE /api/certificates/{id}` reject if referenced.
  - Settings: `GET /api/settings`, `PUT /api/settings` (validate AppState settings).
  - Mutation pipeline: validate new state → `store.save(&new_state)` → `state_swap.store(Arc::new(new_state.clone()))` → apply live: rebuild RouteTable, rebuild CertStore, `waf` reload settings, `guard.replace(new_guard)`. Use a shared `Arc<Runtime>`/`Applier` struct passed to admin.
  - Errors: consistent JSON `{ "error": "..." }`; status codes 400 validation, 401 auth, 409 conflict maybe.
  - Tests with `tower::ServiceExt::oneshot` (dev dep) or call handlers: setup flow, login wrong/right, CSRF rejection, hosts CRUD + validation, upload cert PEM (rcgen in tests), settings update persists + applies. Use temp dir JSON store.
- Admin listener start function `start_admin(listen, router/* state */)` similar to web server (clean bind errors) — can reuse generic pattern from web.rs; no unwrap/expect; tests may call router directly without binding.

**Commit** `feat: add admin auth, json api and live state application`.

---

## Task 6 — Embedded admin SPA

**Files:** `admin-ui/index.html`, `admin-ui/app.js`, `admin-ui/styles.css`, `src/admin.rs` static routes, `src/lib.rs` (if assets module).

- Add routes `/`, `/app.js`, `/styles.css` serving `include_str!` assets with correct content types; no auth required for static assets (login screen is in SPA).
- SPA (plain HTML/CSS/JS, no external CDN, no npm build):
  - Header/sidebar nav; dark/light reasonable design, responsive, accessible labels.
  - Screens: Setup (if needs_setup) / Login; Dashboard (counts: hosts, certs, expiring certs); Proxy Hosts list + add/edit/delete form (domains, scheme, upstream host/port, certificate select, WAF enabled toggle); SSL Certificates list + upload PEM form + "Request Let's Encrypt" form + status/expiry badges + delete; Settings form (rate_limit rps/burst, threshold, blacklist textarea, rules table add/remove/edit); logout.
  - All fetches use `/api/...`, credentials same-origin; store CSRF token from login/session in memory and send `X-CSRF-Token` on mutations; handle errors visibly.
  - No secrets displayed (cert keys never fetched).
- Tests/gates: fmt/clippy/test; static routes maybe unit tested by GET router path once (tower oneshot) returning 200 html.
- Smoke covered in Task 8.

**Commit** `feat: add embedded admin spa for hosts, certificates and settings`.

---

## Task 7 — ACME HTTP-01 manager and renewal

**Files:** `src/acme.rs` (new), `src/lib.rs`, admin trigger wiring from Task 5.

- `AcmeManager`/functions:
  - Account create/restore: `Account::builder()?.create(NewAccount { contact_email: Some(email), terms_of_service_agreed: true, external_account_binding: None }, directory_url, None)` or `from_credentials(serde_json::from_str(acme_account))`; persist `AccountCredentials` JSON in `AppState.acme_account` (serialize). Need inspect instant-acme 0.8.6 exact API.
  - `issue_certificate(domains, challenges, runtime, state_store) -> Result<(), AcmeError>`:
    - New order with identifiers; for each authorization: find `ChallengeType::Http01` challenge, read token (`challenge` struct token / handle), compute key authorization, insert token→key_authorization into `AcmeChallenges`, call `set_ready`, poll authorizations until valid; remove challenge token after validation; generate keypair + CSR DER with rcgen; `finalize_csr(csr_der)`, poll certificate → PEM chain; parse expiry (`x509-parser`); store `CertificateRecord` with source Acme, status Active, cert_pem/key_pem, not_after_unix; persist state; reload CertStore; clear challenge tokens; on failure update record status Error/last_error and persist; remove challenge tokens.
    - Never log account keys/private keys; key_pem stored in state only.
  - Background renewal loop: tokio task interval (e.g. every 12h; also initial check shortly after start) scans Active Acme certs with `not_after_unix` within 30 days → re-issue same domains; backoff on repeated errors; triggered in main (Task 8). Spawn from main runtime? Use dedicated tokio runtime handle? Note main starts web with own runtime; ACME tasks can run on a dedicated tokio runtime thread or via sharing runtime handle; choose simple: spawn a dedicated runtime thread like web or use tokio::runtime::Handle with a global runtime? Plan: use `tokio::runtime::Builder::new_multi_thread().enable_all().build()` and spawn tasks; keep runtime handle alive in a struct (`AcmeHandle`) or spawn tasks using `tokio::spawn` requires runtime context; create runtime in main and pass handle to admin manager for spawning issuance tasks. Simpler: create one shared tokio runtime for web + admin + acme? Currently web::start creates own runtime thread. Could refactor web/admin/acme to a shared runtime later; keep plan flexible: Task 8 wires runtime handle. For Task 7 tests, use `#[tokio::test]`? tokio macros available with full. Unit tests for challenge map/status transitions and stub verification not live network. Live ACME not tested in CI (requires public domain); document.
- Handle account credentials serialization: if instant-acme `AccountCredentials` implements Serialize/Deserialize; verify API in implementation; if not, store to JSON manually? inspect crate.

**Commit** `feat: add acme http-01 manager with certificate renewal`.

---

## Task 8 — Main wiring, config details, runtime apply, docs update

**Files:** `src/main.rs`, `src/config.rs` (any final), `config.example.json`, local `config.json`, `AGENTS.md` (architecture/module map/config sync), maybe `dev.sh`.

- Config example new bootstrap schema (sync with local `config.json` schema; local values consistent: http 0.0.0.0:80, https null, web 127.0.0.1:9001, admin 127.0.0.1:9090, storage json data/state.json, acme maybe email placeholder or null).
- Load config → open store/load state or defaults → build WafEngine from state settings, DynamicGuard, RouteTable, CertStore → start embedded web → start admin listener (with runtime/applier) → start ACME manager/renewal → Pingora Server: http_listen add_tcp; https: TlsSettings resolver (no cert files; `TlsSettings::intermediate("", "")` then `set_cert_resolver`, `enable_h2`, `add_tls_with_settings`) → listeners; add service; run_forever.
- Preflight TLS file code removed (no static cert files); keep structured startup error logs; state/store errors clean, not panics.
- Ensure admin listener binds with clean error (reusable helper from web style).
- Update AGENTS.md architecture/config/module map to reflect new design (config bootstrap schema; admin/state/store/certs/routes/acme modules; security; memo rule stays).
- Ensure config.example.json sync rule satisfied; tests for config example valid (`Config::load` or serde test).

**Commit** `feat: wire admin server, dynamic sni tls and acme into main`.

---

## Task 9 — End-to-end verification

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Smoke on temp ports (avoid 80/9010 collisions; use config e.g. http 18082, web 19002, admin 19090, storage temp):
  - Start binary; `GET /api/setup/status` → needs_setup true; `POST /api/setup` creates admin; login returns cookie + csrf.
  - Create proxy host via API pointing to a local test upstream (e.g. python http.server on 19003); `curl -H "Host: example.test" http://127.0.0.1:18082/` → upstream response; unknown Host → embedded web.
  - Upload self-signed cert via API (rcgen/openssl test generated), enable https listener in config, curl `-k --resolve`/`--connect-to` with SNI? Test SNI via `curl --resolve example.test:18443:127.0.0.1 https://example.test:18443/` (curl uses SNI) → 200.
  - Update settings via API (threshold/blacklist) and verify live effect (no restart): set blacklist 127.0.0.1 → 403; clear → allowed; set threshold low + rule → block.
  - ACME HTTP-01 challenge path: insert token via test/stub? At least verify unknown challenge path returns 404 and known challenge path returns key auth (if hard via running binary, unit tests cover; state explicitly).
  - Per-host WAF toggle: set waf_enabled false for host with sqlmap UA → allowed to upstream; default/true → 403.
  - Storage both backends: restart with redb config and verify persisted hosts/settings/certs survive (setup admin persists; login still works).
- Cleanup processes/ports; final review; commit fixes if needed.

---

## Notes for executor

- Respect `AGENTS.md`: cargo add only, zero unsafe, no production unwrap/expect, English artifacts, config.example sync, memo MCP usage (search before design, save decisions/learnings via memo_mem_save + rag_ingest, session summary).
- Fix dependencies only via `cargo add`; no manual Cargo.toml edits.
- Keep existing 48 tests passing; update fixtures where config/AppState types change.
- API docs/summaries in English; admin UI copy English.
